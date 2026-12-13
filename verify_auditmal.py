#!/usr/bin/env python3
"""
AuditMAL Pre-Commit & Repo Verification Suite.

Runs fast, zero-network checks across:
  1. Python syntax compilation
  2. Frontend JS/JSX static audit (refs, handlers, setters, ErrorBoundary, null guards)
  3. Frontend <-> Backend API route contract alignment
  4. Foreign ADR FX fallback & IFRS conversion helpers
  5. End-to-end FastAPI TestClient route, auth, CSRF, username, portfolio, and report tests
"""
import os
import py_compile
import re
import shutil
import sys
import tempfile
import uuid

ROOT = os.path.dirname(os.path.abspath(__file__))
SERVER_FILE = os.path.join(ROOT, "auditmal_server.py")
sys.path.insert(0, ROOT)


def main() -> int:
    failures = []

    def check(name: str, cond: bool, detail: str = "") -> None:
        if cond:
            print(f"  [PASS] {name}")
        else:
            print(f"  [FAIL] {name}: {detail}")
            failures.append((name, detail))

    print("1. Python compilation")
    try:
        py_compile.compile(SERVER_FILE, doraise=True)
        check("py_compile auditmal_server.py", True)
    except Exception as exc:
        check("py_compile auditmal_server.py", False, str(exc))
        return 1

    import auditmal_server
    from fastapi.testclient import TestClient

    html = auditmal_server.HTML_PAGE
    m = re.search(r'<script type="text/babel">(.*?)</script>', html, re.S)
    check("Babel script block present", bool(m))
    js = m.group(1) if m else ""
    js_lines = js.splitlines()

    print("\n2. Frontend JS/JSX static audit")
    declared_refs = set(re.findall(r'\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*Ref)\s*=\s*useRef', js))
    used_refs = set(re.findall(r'\b([A-Za-z_$][A-Za-z0-9_$]*Ref)\b', js)) - {"useRef"}
    undeclared_refs = sorted(used_refs - declared_refs)
    check("All *Ref variables declared", not undeclared_refs, f"undeclared={undeclared_refs}")

    curr_refs = set(re.findall(r'\b([A-Za-z_$][A-Za-z0-9_$]*)\.current\b', js))
    undeclared_curr = sorted(curr_refs - declared_refs)
    check("All .current refs declared", not undeclared_curr, f"undeclared={undeclared_curr}")

    decls = set(re.findall(r'\b(?:const|let|var|function|class)\s+([A-Za-z_$][A-Za-z0-9_$]*)', js))
    for pat in (r'\b(?:const|let|var)\s*\[([^\]]+)\]', r'\b(?:const|let|var)\s*\{([^}]+)\}', r'\(([^()]{0,300})\)\s*(?:=>|\{)'):
        for m2 in re.finditer(pat, js):
            decls.update(re.findall(r'[A-Za-z_$][A-Za-z0-9_$]*', m2.group(1)))
    for m2 in re.finditer(r'\b([A-Za-z_$][A-Za-z0-9_$]*)\s*=>', js):
        decls.add(m2.group(1))

    missing_jsx_props = []
    for idx, line in enumerate(js_lines, 1):
        for m2 in re.finditer(r'\b(on[A-Z][A-Za-z]+|ref)=\{\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\}', line):
            if m2.group(2) not in decls:
                missing_jsx_props.append(f"script:{idx}:{m2.group(2)}")
    check("All JSX event handlers & refs declared", not missing_jsx_props, str(missing_jsx_props))

    missing_comps = sorted(c for c in set(re.findall(r'<([A-Z][A-Za-z0-9_]*)[\s/>]', js)) if c not in decls)
    check("All JSX components declared", not missing_comps, str(missing_comps))
    check("AppErrorBoundary wraps <App />", "class AppErrorBoundary extends React.Component" in js and "<AppErrorBoundary><App /></AppErrorBoundary>" in js)
    check("TradingViewOHLCVChart try/catch guard", "catch (chartErr)" in js)

    print("\n3. Frontend <-> Backend API route contract")
    be_paths = {getattr(r, "path", "") for r in auditmal_server.app.routes}
    fe_static_apis = sorted(
        a for a in set(re.findall(r'/api/[a-zA-Z0-9_/-]+', js))
        if not a.endswith("/") and a not in ("/api/stock", "/api/portfolio/holdings")
    )
    unmatched_apis = [a for a in fe_static_apis if a not in be_paths]
    check("All static frontend /api/... routes exist in FastAPI", not unmatched_apis, f"unmatched={unmatched_apis}")

    print("\n4. Foreign ADR FX fallback & cache version")
    twd = auditmal_server._resolve_fx_to_usd("TWD", allow_yf=False)
    eur = auditmal_server._resolve_fx_to_usd("EUR", allow_yf=False)
    usd = auditmal_server._resolve_fx_to_usd("USD", allow_yf=False)
    check("FX fallback TWD/EUR/USD valid", bool(twd and 0.02 < twd < 0.05 and eur and 0.9 < eur < 1.3 and usd == 1.0), f"TWD={twd}, EUR={eur}, USD={usd}")

    print("\n5. End-to-end FastAPI TestClient suite")
    tmp_dir = tempfile.mkdtemp(prefix="auditmal_verify_")
    orig_user_db = auditmal_server.USER_DB_PATH
    try:
        auditmal_server.USER_DB_PATH = os.path.join(tmp_dir, "verify_users.db")
        auditmal_server.init_user_db()
        client = TestClient(auditmal_server.app, raise_server_exceptions=False)

        for path in [
            "/",
            "/stock/AAPL",
            "/stock/TSM",
            "/favicon.svg",
            "/api/health",
            "/api/approved",
            "/api/market/heatmap?mode=standard",
            "/api/market/heatmap?mode=compliant",
            "/api/ask/quota",
            "/api/whitepaper/pdf",
            "/api/search?q=TSM",
            "/api/stock/TSM/chart?tf=1Y",
            "/api/stock/TSM/news?name=TSMC",
        ]:
            r = client.get(path)
            check(f"GET {path}", r.status_code == 200, f"status={r.status_code}")

        # /api/discovery and /api/stock/TSM should never return 500 even when offline
        r_disc = client.get("/api/discovery")
        check("GET /api/discovery (no 500)", r_disc.status_code != 500, f"status={r_disc.status_code}")
        r_tsm = client.get("/api/stock/TSM")
        check("GET /api/stock/TSM (no 500)", r_tsm.status_code != 500, f"status={r_tsm.status_code}")

        # Full CSRF-protected auth + username + portfolio + report lifecycle
        csrf = client.cookies.get(auditmal_server.CSRF_COOKIE_NAME, "")
        hdrs = {"X-CSRF-Token": csrf} if csrf else {}
        uname = f"usr_{uuid.uuid4().hex[:6]}"
        email = f"{uname}@example.com"
        pw = "StrongTestPass1234!"

        r_up = client.post("/api/auth/signup", json={"email": email, "password": pw, "username": uname}, headers=hdrs)
        check("POST /api/auth/signup", r_up.status_code == 200 and r_up.json().get("user", {}).get("username") == uname, f"status={r_up.status_code} body={r_up.text[:120]}")

        csrf = client.cookies.get(auditmal_server.CSRF_COOKIE_NAME, csrf)
        hdrs = {"X-CSRF-Token": csrf} if csrf else {}

        r_dup_e = client.post("/api/auth/signup", json={"email": email.upper(), "password": pw, "username": f"u2_{uuid.uuid4().hex[:5]}"}, headers=hdrs)
        check("Duplicate email blocked", r_dup_e.status_code in (400, 409), f"status={r_dup_e.status_code}")

        r_dup_u = client.post("/api/auth/signup", json={"email": f"other_{uuid.uuid4().hex[:5]}@example.com", "password": pw, "username": uname.upper()}, headers=hdrs)
        check("Duplicate username blocked", r_dup_u.status_code in (400, 409), f"status={r_dup_u.status_code}")

        r_me = client.get("/api/auth/me")
        check("GET /api/auth/me (authenticated)", r_me.status_code == 200 and r_me.json().get("authenticated") is True, r_me.text[:120])

        new_uname = f"new_{uuid.uuid4().hex[:6]}"
        r_un = client.post("/api/auth/username", json={"username": new_uname}, headers=hdrs)
        check("POST /api/auth/username", r_un.status_code == 200 and r_un.json().get("user", {}).get("username") == new_uname, f"status={r_un.status_code} body={r_un.text[:120]}")

        r_pf_add = client.post("/api/portfolio/holdings", json={"ticker": "TSM", "shares": 10, "avg_cost": 200.0, "dividends_received": 50.0}, headers=hdrs)
        check("POST /api/portfolio/holdings", r_pf_add.status_code == 200 and len(r_pf_add.json().get("holdings", [])) == 1, f"status={r_pf_add.status_code} body={r_pf_add.text[:120]}")

        r_pf_get = client.get("/api/portfolio")
        check("GET /api/portfolio", r_pf_get.status_code == 200 and r_pf_get.json().get("summary", {}).get("count") == 1, f"status={r_pf_get.status_code}")

        r_pf_del = client.delete("/api/portfolio/holdings/TSM", headers=hdrs)
        check("DELETE /api/portfolio/holdings/TSM", r_pf_del.status_code == 200 and r_pf_del.json().get("summary", {}).get("count") == 0, f"status={r_pf_del.status_code}")

        r_rep = client.post("/api/report", json={"ticker": "TSM", "category": "Financial Ratios", "note": "Verification test"}, headers=hdrs)
        check("POST /api/report", r_rep.status_code == 200, f"status={r_rep.status_code}")

        r_out = client.post("/api/auth/logout", headers=hdrs)
        check("POST /api/auth/logout", r_out.status_code == 200, f"status={r_out.status_code}")

        r_me2 = client.get("/api/auth/me")
        check("GET /api/auth/me (logged out)", r_me2.status_code == 200 and r_me2.json().get("authenticated") is False, r_me2.text[:120])

        csrf = client.cookies.get(auditmal_server.CSRF_COOKIE_NAME, csrf)
        hdrs = {"X-CSRF-Token": csrf} if csrf else {}
        r_in = client.post("/api/auth/login", json={"email": email, "password": pw}, headers=hdrs)
        check("POST /api/auth/login", r_in.status_code == 200 and r_in.json().get("user", {}).get("username") == new_uname, f"status={r_in.status_code} body={r_in.text[:120]}")

        # 5. Ask AuditMAL / AI context builder & ADR normalization regression tests
        sample_tsm_flat = {
            "ticker": "TSM",
            "company_name": "Taiwan Semiconductor Manufacturing Co Ltd",
            "sector": "Semiconductors",
            "industry": "Semiconductors",
            "price": 337.64,
            "quarter": "2026Q4",
            "total_revenue": 88_270_000_000.0,
            "interest_income": 18_000_000.0,
            "total_debt": 5_110_000_000.0,
            "total_assets": 203_500_000_000.0,
            "cash_and_marketable": 64_600_000_000.0,
            "market_cap_pit": 1_750_000_000_000.0,
            "market_cap_36m": 1_340_000_000_000.0,
            "operating_leases_excluded": 1_200_000_000.0,
            "dod_awards_usd": 0.0,
            "dod_ratio_pct": 0.0,
            "sipri_match": False,
            "kinetic_dod_usd": 0.0,
            "pac_disbursements_4yr_usd": 0.0,
            "lda_flag": False,
            "geopolitical_flag": None,
            "description": "Dedicated semiconductor foundry.",
        }
        ai_ctx = auditmal_server._build_ai_stock_context(sample_tsm_flat, "TSM", "STRICT")
        check(
            "AI context extracts non-null ratios from flat audit_stock dict",
            ai_ctx["impure_revenue_pct"] == 0.02
            and ai_ctx["debt_ratio_pct"] is not None
            and ai_ctx["cash_ratio_pct"] is not None
            and ai_ctx["dod_ratio_pct"] == 0.0
            and ai_ctx["total_score"] is not None,
            f"ctx={ai_ctx}",
        )
        check(
            "AI context sets explicit CLEAR status for clear Ethics/Rule 3.1c screens",
            ai_ctx["defense_and_sipri_status"].startswith("CLEAR")
            and ai_ctx["pac_and_lda_status"].startswith("CLEAR")
            and ai_ctx["rule_3_1c_and_geopolitical_status"].startswith("CLEAR"),
            f"statuses={(ai_ctx['defense_and_sipri_status'], ai_ctx['pac_and_lda_status'], ai_ctx['rule_3_1c_and_geopolitical_status'])}",
        )

        # ADR normalization: TWD 52W range ($1415-$2590 vs $337.64 USD) + 5x ordinary-share 36M cap ($6.80T)
        tsm_quote = auditmal_server._normalize_adr_quote_metrics({
            "price": 337.64,
            "avg_price_36m": 262.0,
            "shares_outstanding": 25_932_000_000.0,  # ordinary shares (5x ADR)
            "market_cap_pit": 1_750_000_000_000.0,   # ~$1.75T USD
            "market_cap_36m": None,
            "fifty_two_week_low": 1415.0,            # TWD leaked by Finnhub
            "fifty_two_week_high": 2590.0,           # TWD leaked by Finnhub
            "bars": [
                {"o": 240.0, "h": 255.0, "l": 235.0, "c": 250.0, "v": 1000},
                {"o": 330.0, "h": 445.0, "l": 325.0, "c": 337.64, "v": 2000},
            ],
        })
        check(
            "ADR 52W range rejects TWD values and derives USD range from bars",
            tsm_quote["fifty_two_week_low"] == 235.0 and tsm_quote["fifty_two_week_high"] == 445.0,
            f"52W={(tsm_quote.get('fifty_two_week_low'), tsm_quote.get('fifty_two_week_high'))}",
        )
        check(
            "ADR 36M market cap normalizes 5x ordinary-share inflation (~$1.36T, not $6.80T)",
            1_200_000_000_000.0 <= tsm_quote["market_cap_36m"] <= 1_500_000_000_000.0,
            f"mc36m={tsm_quote.get('market_cap_36m')}",
        )
        check(
            "Frontend stock-map race guard & deterministic Ethics score present",
            "selectReqIdRef" in html and "selectAbortRef" in html and "isStockLoaded" in html and "detT3Score" in html,
            "missing race guard or deterministic Ethics score in HTML",
        )
        r_health_pg = client.get("/api/health").json()
        check(
            "/api/health reports user_db and persistence flags",
            r_health_pg.get("user_db") in ("postgresql", "sqlite") and "user_db_persistent" in r_health_pg and "auth_pepper_persistent" in r_health_pg,
            f"health={r_health_pg}",
        )
        orig_db_env = os.environ.get("DATABASE_URL")
        try:
            os.environ["DATABASE_URL"] = ' "postgres://user:pass@ep-test.neon.tech/neondb?sslmode=require" '
            norm_url = auditmal_server._resolve_database_url()
            check(
                "_resolve_database_url normalizes postgres:// and strips quotes",
                norm_url == "postgresql://user:pass@ep-test.neon.tech/neondb?sslmode=require",
                f"norm_url={norm_url}",
            )
        finally:
            if orig_db_env is None:
                os.environ.pop("DATABASE_URL", None)
            else:
                os.environ["DATABASE_URL"] = orig_db_env

        # 6. Commodity futures support (GC=F, SI=F, CL=F, HE=F)
        r_comm_s = client.get("/api/search?q=GC%3DF")
        comm_tickers = [x.get("ticker") for x in (r_comm_s.json().get("results") or [])] if r_comm_s.status_code == 200 else []
        check("GET /api/search?q=GC=F finds Gold Futures", r_comm_s.status_code == 200 and "GC=F" in comm_tickers, f"results={comm_tickers}")

        r_comm_gold = client.get("/api/search?q=gold")
        gold_tickers = [x.get("ticker") for x in (r_comm_gold.json().get("results") or [])] if r_comm_gold.status_code == 200 else []
        check("GET /api/search?q=gold finds GC=F", r_comm_gold.status_code == 200 and "GC=F" in gold_tickers, f"results={gold_tickers}")

        r_gc = client.get("/api/stock/GC%3DF")
        gc_json = r_gc.json() if r_gc.status_code == 200 else {}
        check(
            "GET /api/stock/GC=F returns COMMODITY audit with AAOIFI futures screen",
            r_gc.status_code == 200 and gc_json.get("asset_type") == "COMMODITY" and gc_json.get("company_name") == "Gold Futures" and len(gc_json.get("prohibited_services") or []) == 1,
            f"status={r_gc.status_code} body={str(gc_json)[:160]}",
        )

        r_gc_chart = client.get("/api/stock/GC%3DF/chart?tf=1Y")
        check("GET /api/stock/GC=F/chart?tf=1Y returns 200", r_gc_chart.status_code == 200, f"status={r_gc_chart.status_code}")
        check(
            "Commodity view includes commodity_meta and Futures Contracts Are Prohibited notice",
            isinstance(gc_json.get("commodity_meta"), dict)
            and gc_json["commodity_meta"].get("underlying_halal") is True
            and gc_json["commodity_meta"].get("unit") == "troy oz"
            and "Futures Contracts Are Prohibited" in html
            and "Troy Oz" in html,
            f"meta={gc_json.get('commodity_meta')}",
        )
        import asyncio as _asyncio
        gold_spot = _asyncio.run(
            auditmal_server._build_commodity_spot_meta(
                auditmal_server.COMMODITY_CATALOG["GC=F"], 2700.0, "COMEX", True, True, "SGOL"
            )
        )
        check(
            "Gold spot meta computes per-oz, per-gram, per-kg, and 85g Zakat Nisab",
            gold_spot["spot_price"] == 2700.0
            and abs(gold_spot["price_per_gram"] - 86.81) < 0.05
            and abs(gold_spot["nisab_usd"] - 7378.60) < 1.0,
            f"gold_spot={gold_spot}",
        )

        # 7. Privacy Policy & Terms of Service pages
        r_priv = client.get("/privacy")
        check("GET /privacy returns 200 HTML", r_priv.status_code == 200 and "Privacy Policy" in r_priv.text, f"status={r_priv.status_code}")
        r_tos = client.get("/terms")
        check("GET /terms returns 200 HTML", r_tos.status_code == 200 and "Terms of Service" in r_tos.text, f"status={r_tos.status_code}")
        check(
            "Footer uses text links for Privacy Policy & Terms of Service",
            'href="/privacy"' in html and 'href="/terms"' in html and "openLegalPage" in html,
            "missing /privacy or /terms text links",
        )

        # 8. Performance, Compression, ETag & L1/L2 Cache Optimizations
        r_gz = client.get("/", headers={"Accept-Encoding": "gzip"})
        etag = r_gz.headers.get("etag")
        check(
            "GET / returns GZip-compressed HTML with ETag",
            r_gz.status_code == 200 and r_gz.headers.get("content-encoding") == "gzip" and bool(etag),
            f"encoding={r_gz.headers.get('content-encoding')}, etag={etag}",
        )
        r_304 = client.get("/", headers={"If-None-Match": etag or ""})
        check(
            "GET / with matching If-None-Match returns 304 Not Modified",
            r_304.status_code == 304,
            f"status={r_304.status_code}",
        )
        r_fav_cc = client.get("/favicon.svg")
        check(
            "Static assets include Cache-Control max-age header",
            "max-age=86400" in (r_fav_cc.headers.get("cache-control") or ""),
            f"cache-control={r_fav_cc.headers.get('cache-control')}",
        )
        c1 = auditmal_server._get_http_client()
        c2 = auditmal_server._get_http_client()
        check("Pooled HTTP client returns shared singleton instance", c1 is c2, "different client instances")
        auditmal_server.save_cached_quote("_TEST_OPT", {"price": 123.45})
        q_hit = auditmal_server.get_cached_quote("_TEST_OPT", ttl_sec=60)
        check("L1/L2 quote cache round-trip works", bool(q_hit and q_hit.get("price") == 123.45), f"q_hit={q_hit}")
        auditmal_server.save_cached_review("_TEST_REV_FALLBACK", {"provider": "AUDITMAL ENGINE", "summaryText": "fallback"})
        check(
            "L1/L2 review cache ignores deterministic fallback entries",
            auditmal_server.get_cached_review("_TEST_REV_FALLBACK") is None,
            "fallback review should not be returned as cached",
        )

        # 9. Chart Zoom Bounds, Layout Overflow & Visual Restraint Regression Tests
        html = r_gz.text
        check(
            "TradingView chart locks left/right edges, resize range, and minBarSpacing",
            all(k in html for k in (
                "fixLeftEdge: true",
                "fixRightEdge: true",
                "lockVisibleTimeRangeOnResize: true",
                "minBarSpacing: 1.5",
                "rightOffset: 0",
                "autoScale: true",
                "vertTouchDrag: false",
            )),
            "missing one or more TradingView zoom-away lock options",
        )
        check(
            "TradingView chart includes Reset zoom action and resets hover on ticker/timeframe change",
            'title="Reset chart zoom"' in html and "setHoveredBar(null);" in html and "setSvgHoverIdx(null);" in html,
            "missing chart reset button or hover reset effect",
        )
        check(
            "Compliance Ledger header and ThresholdBar cap prevent awkward wrapping",
            'text-lg font-bold text-[#F7F2E2] whitespace-nowrap">Compliance Ledger</h3>' in html
            and 'title="Flag a ratio, receipt, or verdict issue">⚑ Flag</button>' in html
            and 'text-[#D4AF37]/80 whitespace-nowrap' in html
            and 'whitespace-nowrap' in html,
            "missing nowrap guards on Compliance Ledger header or ThresholdBar",
        )
        check(
            "Detail view uses restrained obsidian surfaces and underline timeframe tabs",
            "0 0 46px rgba(16, 185, 129" not in html
            and "bg-gradient-to-r from-[#F3DC8B] to-[#D4AF37]" not in html
            and "border-b-2 font-tabular text-xs font-semibold" in html,
            "excessive neon glow or gradient pill timeframe buttons still present",
        )

        # 10. Ethics Score Integration & Tier 3 Parity Regression Tests
        req_pass = auditmal_server.ReviewRequest(
            ticker="ASML",
            company_name="ASML Holding NV",
            sector="Semiconductors",
            policy_mode="STRICT",
            overall_status="COMPLIANT_WITH_PURIFICATION",
            total_score=94.6,
            impure_revenue_pct=0.68,
            debt_ratio_pct=1.13,
            cash_ratio_pct=3.43,
            dod_ratio_pct=0.0,
        )
        parsed_qual = auditmal_server._parse_ai_review_payload(
            {
                "summaryText": "ASML passes core business, balance sheet, and ethics screening with minor supply chain review.",
                "ethicsScore": 25.5,
                "defenseScore": 14.0,
                "pacGeoScore": 11.5,
                "tier3Status": "PASS",
                "ethicsHardGate": False,
                "aiGeopoliticalFlag": None,
            },
            req_pass,
            "GEMINI",
        )
        check(
            "AI review preserves qualitative ethicsScore (25.5/30) on passing stock",
            bool(parsed_qual and parsed_qual["ethicsScore"] == 25.5 and parsed_qual["tier3Status"] == "PASS"),
            f"parsed_qual={parsed_qual}",
        )
        parsed_zero_guard = auditmal_server._parse_ai_review_payload(
            {
                "summaryText": "ASML passes core business, balance sheet, and ethics screening with no violations.",
                "ethicsScore": 0,
                "defenseScore": 15.0,
                "pacGeoScore": 14.0,
                "tier3Status": "PASS",
                "ethicsHardGate": False,
                "aiGeopoliticalFlag": None,
            },
            req_pass,
            "GEMINI",
        )
        check(
            "AI review guards against accidental 0.0 ethicsScore when no hard gate triggered",
            bool(parsed_zero_guard and parsed_zero_guard["ethicsScore"] == 29.0 and parsed_zero_guard["tier3Status"] == "PASS"),
            f"parsed_zero_guard={parsed_zero_guard}",
        )
        parsed_hard_gate = auditmal_server._parse_ai_review_payload(
            {
                "summaryText": "Flagged for conflict-zone surveillance complicity under Tier 3 Rule 3.1b.",
                "ethicsScore": 18.0,
                "defenseScore": 9.0,
                "pacGeoScore": 9.0,
                "tier3Status": "FAIL",
                "ethicsHardGate": True,
                "aiGeopoliticalFlag": "Conflict-zone surveillance complicity",
            },
            req_pass,
            "GEMINI",
        )
        check(
            "AI review forces ethicsScore=0.0 and FAIL on ethics hard gate",
            bool(parsed_hard_gate and parsed_hard_gate["ethicsScore"] == 0.0 and parsed_hard_gate["tier3Status"] == "FAIL"),
            f"parsed_hard_gate={parsed_hard_gate}",
        )
        check(
            "Frontend integrates aiReview.ethicsScore bounded by detT3Score and syncs Ledger Tier 3 FAIL badge",
            "hasAiEthics ? Math.min(detT3Score, aiReview.ethicsScore) : detT3Score" in html
            and "activeEval.t3Failed ? 'FAIL' :" in html,
            "missing frontend Ethics score integration or Tier 3 badge parity",
        )

        # 11. Contested Dual-Use Weapons-Chip Debate (TXN / ADI / MCHP -> Null Ethics Score)
        txn_stock = {
            "ticker": "TXN",
            "company_name": "Texas Instruments Incorporated",
            "sector": "Technology",
            "industry": "Semiconductors",
            "total_revenue": 15_640_000_000,
            "interest_income": 320_000_000,
            "market_cap_36m": 165_000_000_000,
            "total_debt": 13_000_000_000,
            "total_assets": 50_000_000_000,
            "cash_and_marketable": 7_500_000_000,
            "dod_ratio_pct": 0.0,
            "sipri_match": False,
            "kinetic_dod_usd": 0.0,
            "pac_disbursements_4yr_usd": 0.0,
            "lda_flag": False,
            "geopolitical_flag": None,
            "ethics_borderline_reason": auditmal_server.ETHICS_BORDERLINE_ADVISORIES["TXN"],
        }
        txn_snap = auditmal_server._evaluate_holding_snapshot(txn_stock, policy_mode="STRICT")
        txn_ctx = auditmal_server._build_ai_stock_context(txn_stock, "TXN", policy_mode="STRICT")
        check(
            "TXN snapshot & AI context set Ethics score to None and status to DOUBTFUL_AUDIT_REQUIRED",
            txn_snap["status"] == "DOUBTFUL_AUDIT_REQUIRED"
            and txn_ctx["ethics_score_out_of_30"] is None
            and txn_ctx["total_score"] is None,
            f"snap={txn_snap}, ctx_eth={txn_ctx.get('ethics_score_out_of_30')}, ctx_tot={txn_ctx.get('total_score')}",
        )
        req_txn = auditmal_server.ReviewRequest(
            ticker="TXN",
            company_name="Texas Instruments Incorporated",
            sector="Technology",
            industry="Semiconductors",
            policy_mode="STRICT",
            overall_status="DOUBTFUL_AUDIT_REQUIRED",
            impure_revenue_pct=2.05,
            debt_ratio_pct=7.88,
            cash_ratio_pct=4.55,
            dod_ratio_pct=0.0,
            ethics_borderline_reason=auditmal_server.ETHICS_BORDERLINE_ADVISORIES["TXN"],
        )
        txn_det = auditmal_server._deterministic_review_dict(req_txn, provider="AUDITMAL ENGINE")
        txn_ai = auditmal_server._parse_ai_review_payload(
            {
                "summaryText": "Texas Instruments produces general-purpose commercial analog chips subject to gray-market weapons diversion inquiries.",
                "ethicsScore": 28.0,
                "defenseScore": 14.0,
                "pacGeoScore": 14.0,
                "tier3Status": "PASS",
                "ethicsHardGate": False,
                "aiGeopoliticalFlag": None,
            },
            req_txn,
            "GEMINI",
        )
        check(
            "TXN deterministic & AI reviews both return ethicsScore=None and tier3Status=DOUBTFUL",
            txn_det["ethicsScore"] is None
            and txn_det["tier3Status"] == "DOUBTFUL"
            and bool(txn_ai and txn_ai["ethicsScore"] is None and txn_ai["tier3Status"] == "DOUBTFUL"),
            f"det={txn_det.get('ethicsScore')}/{txn_det.get('tier3Status')}, ai={txn_ai}",
        )
        check(
            "Frontend Ethics tile renders N/A (not 0.0) when t3Score is null",
            "{activeEval.t3Score != null ? Number(activeEval.t3Score).toFixed(1) : 'N/A'}" in html
            and "ethicsBorderlineReason" in html,
            "missing N/A rendering for null t3Score in frontend",
        )

        # 12. TASE / Israeli-Domiciled Geopolitical Exclusion (ELALF, .TA, TEL AVIV STOCK EXCHANGE)
        elal_stock = {
            "ticker": "ELALF",
            "company_name": "El Al Israel Airlines Ltd",
            "exchange": "TEL AVIV STOCK EXCHANGE",
            "sector": "Industrials",
            "industry": "Airlines",
            "total_revenue": 2_500_000_000,
            "interest_income": 61_750_000,
            "market_cap_36m": 2_000_000_000,
            "total_debt": 205_800_000,
            "total_assets": 806_000_000,
            "cash_and_marketable": 45_600_000,
            "dod_ratio_pct": 0.0,
            "sipri_match": False,
            "kinetic_dod_usd": 0.0,
            "pac_disbursements_4yr_usd": 0.0,
            "lda_flag": False,
            "geopolitical_flag": None,
        }
        elal_snap = auditmal_server._evaluate_holding_snapshot(elal_stock, policy_mode="STRICT")
        elal_ctx = auditmal_server._build_ai_stock_context(elal_stock, "ELALF", policy_mode="STRICT")
        tase_flag = auditmal_server._resolve_geopolitical_flag("NICE.TA", company_name="Nice Ltd", exchange="TASE")
        check(
            "ELALF and TASE-listed / Israeli-domiciled issuers fail Tier 3 geopolitical screen (NON_COMPLIANT, 0.0)",
            elal_snap["status"] == "NON_COMPLIANT"
            and elal_ctx["ethics_score_out_of_30"] == 0.0
            and elal_ctx["total_score"] == 0.0
            and bool(tase_flag and tase_flag.get("category") == "SOVEREIGN_EXCHANGE_DOMICILE"),
            f"snap={elal_snap}, ctx_eth={elal_ctx.get('ethics_score_out_of_30')}, tase_flag={tase_flag}",
        )

        # 6. Stripe Billing & Webhooks (mocked Stripe client, real HMAC webhook signatures)
        print("\n6. Stripe Billing & Webhooks (mocked)")
        import hashlib, hmac, json, time as _time
        from types import SimpleNamespace

        orig_env = {
            k: os.environ.get(k)
            for k in (
                "STRIPE_SECRET_KEY",
                "STRIPE_WEBHOOK_SECRET",
                "STRIPE_PRICE_ID_MONTHLY",
                "STRIPE_PRICE_ID_ANNUAL",
                "STRIPE_PORTAL_CONFIGURATION_ID",
            )
        }
        orig_get_stripe_client = auditmal_server._get_stripe_client
        try:
            wh_secret = "whsec_verify_test_secret_12345"
            os.environ["STRIPE_SECRET_KEY"] = "sk_test_mock_verify"
            os.environ["STRIPE_WEBHOOK_SECRET"] = wh_secret
            os.environ["STRIPE_PRICE_ID_MONTHLY"] = "price_mock_monthly_cad"
            os.environ["STRIPE_PRICE_ID_ANNUAL"] = "price_mock_annual_cad"
            os.environ["STRIPE_PORTAL_CONFIGURATION_ID"] = "bpc_mock_portal"

            # Sign up a fresh test user for billing flows
            b_client = TestClient(auditmal_server.app, raise_server_exceptions=False)
            b_client.get("/")
            b_csrf = b_client.cookies.get("auditmal_csrf", "")
            b_email = f"billing_{uuid.uuid4().hex[:8]}@example.com"
            b_uname = f"bill_{uuid.uuid4().hex[:6]}"
            r_b_signup = b_client.post(
                "/api/auth/signup",
                json={"email": b_email, "password": "StrongBillingPassword123!", "username": b_uname},
                headers={"X-CSRF-Token": b_csrf},
            )
            check("Billing test user signup", r_b_signup.status_code == 200, f"status={r_b_signup.status_code}")
            b_user_id = r_b_signup.json()["user"]["id"]
            b_csrf = b_client.cookies.get("auditmal_csrf", b_csrf)

            r_cfg = b_client.get("/api/billing/config")
            cfg_body = r_cfg.json()
            check(
                "GET /api/billing/config returns CAD 8.99 monthly & 79.99 annual",
                r_cfg.status_code == 200
                and cfg_body.get("enabled") is True
                and cfg_body.get("currency") == "CAD"
                and [p["amount_cents"] for p in cfg_body.get("plans", [])] == [899, 7999],
                str(cfg_body),
            )

            mock_state = {
                "checkout_calls": 0,
                "subs": {
                    "sub_active_new": {
                        "id": "sub_active_new",
                        "customer": "cus_mock_1",
                        "status": "active",
                        "cancel_at_period_end": False,
                        "current_period_end": int(_time.time()) + 30 * 86400,
                        "metadata": {"user_id": str(b_user_id), "plan_interval": "year"},
                        "items": {"data": [{"price": {"recurring": {"interval": "year"}}}]},
                    },
                    "sub_old_canceled": {
                        "id": "sub_old_canceled",
                        "customer": "cus_mock_1",
                        "status": "canceled",
                        "cancel_at_period_end": False,
                        "current_period_end": int(_time.time()) - 86400,
                        "metadata": {"user_id": str(b_user_id), "plan_interval": "month"},
                        "items": {"data": [{"price": {"recurring": {"interval": "month"}}}]},
                    },
                },
            }

            class _MockStripeV1:
                class customers:
                    @staticmethod
                    def create(params=None, options=None):
                        return {"id": "cus_mock_1"}

                class checkout:
                    class sessions:
                        @staticmethod
                        def create(params=None, options=None):
                            mock_state["checkout_calls"] += 1
                            return {
                                "id": f"cs_mock_{mock_state['checkout_calls']}",
                                "url": f"https://checkout.stripe.com/c/pay/cs_mock_{mock_state['checkout_calls']}",
                            }

                        @staticmethod
                        def retrieve(sid):
                            return {
                                "id": sid,
                                "status": "complete",
                                "payment_status": "paid",
                                "customer": "cus_mock_1",
                                "subscription": "sub_active_new",
                                "client_reference_id": str(b_user_id),
                                "metadata": {"user_id": str(b_user_id)},
                            }

                class subscriptions:
                    @staticmethod
                    def retrieve(sub_id):
                        return mock_state["subs"][sub_id]

                class billing_portal:
                    class sessions:
                        @staticmethod
                        def create(params=None):
                            return {"url": "https://billing.stripe.com/p/session/mock_portal_1"}

            auditmal_server._get_stripe_client = lambda: SimpleNamespace(v1=_MockStripeV1())

            # Checkout creation + idempotent retry with same client_request_key
            r_chk1 = b_client.post(
                "/api/billing/checkout",
                json={"interval": "year", "client_request_key": "req-key-1"},
                headers={"X-CSRF-Token": b_csrf},
            )
            r_chk2 = b_client.post(
                "/api/billing/checkout",
                json={"interval": "year", "client_request_key": "req-key-1"},
                headers={"X-CSRF-Token": b_csrf},
            )
            check(
                "POST /api/billing/checkout idempotent retry reuses original session",
                r_chk1.status_code == 200
                and r_chk2.status_code == 200
                and r_chk1.json()["session_id"] == r_chk2.json()["session_id"]
                and r_chk2.json().get("reused") is True
                and mock_state["checkout_calls"] == 1,
                f"c1={r_chk1.text}, c2={r_chk2.text}, calls={mock_state['checkout_calls']}",
            )

            def _sign_wh(payload_dict: dict) -> tuple:
                raw = json.dumps(payload_dict).encode("utf-8")
                ts = str(int(_time.time()))
                sig = hmac.new(wh_secret.encode("utf-8"), f"{ts}.".encode("utf-8") + raw, hashlib.sha256).hexdigest()
                return raw, f"t={ts},v1={sig}"

            # Bad signature rejected
            r_bad_wh = b_client.post("/api/webhooks/stripe", content=b"{}", headers={"Stripe-Signature": "t=1,v1=bad"})
            check("Webhook rejects invalid Stripe-Signature with 400", r_bad_wh.status_code == 400, f"status={r_bad_wh.status_code}")

            # checkout.session.completed activates PRO
            ev_complete = {
                "id": "evt_complete_1",
                "type": "checkout.session.completed",
                "data": {
                    "object": {
                        "id": "cs_mock_1",
                        "customer": "cus_mock_1",
                        "subscription": "sub_active_new",
                        "client_reference_id": str(b_user_id),
                        "metadata": {"user_id": str(b_user_id)},
                    }
                },
            }
            raw_ev, sig_ev = _sign_wh(ev_complete)
            r_wh1 = b_client.post("/api/webhooks/stripe", content=raw_ev, headers={"Stripe-Signature": sig_ev})
            r_st1 = b_client.get("/api/billing/status")
            check(
                "Webhook checkout.session.completed upgrades user to PRO",
                r_wh1.status_code == 200 and r_st1.status_code == 200 and r_st1.json().get("is_pro") is True and r_st1.json().get("plan_tier") == "PRO",
                f"wh={r_wh1.text}, st={r_st1.text}",
            )

            # Duplicate webhook delivery is deduplicated
            r_wh_dup = b_client.post("/api/webhooks/stripe", content=raw_ev, headers={"Stripe-Signature": sig_ev})
            check(
                "Duplicate webhook event_id returns duplicate=True",
                r_wh_dup.status_code == 200 and r_wh_dup.json().get("duplicate") is True,
                r_wh_dup.text,
            )

            # Stale older canceled subscription webhook does not overwrite newer active subscription
            ev_stale = {
                "id": "evt_stale_old_sub",
                "type": "customer.subscription.deleted",
                "data": {
                    "object": {
                        "id": "sub_old_canceled",
                        "customer": "cus_mock_1",
                        "status": "canceled",
                        "metadata": {"user_id": str(b_user_id)},
                    }
                },
            }
            raw_stale, sig_stale = _sign_wh(ev_stale)
            r_wh_stale = b_client.post("/api/webhooks/stripe", content=raw_stale, headers={"Stripe-Signature": sig_stale})
            r_st_after_stale = b_client.get("/api/billing/status")
            check(
                "Stale older canceled sub webhook does not downgrade newer active sub",
                r_wh_stale.status_code == 200 and r_st_after_stale.json().get("is_pro") is True,
                f"st={r_st_after_stale.text}",
            )

            # Webhook arriving for unknown / not-yet-saved user returns 500 so Stripe retries
            ev_unknown = {
                "id": "evt_unknown_user",
                "type": "customer.subscription.updated",
                "data": {
                    "object": {
                        "id": "sub_missing",
                        "customer": "cus_missing",
                        "status": "active",
                        "metadata": {"user_id": "99999999"},
                    }
                },
            }
            mock_state["subs"]["sub_missing"] = {
                "id": "sub_missing",
                "customer": "cus_missing",
                "status": "active",
                "metadata": {"user_id": "99999999"},
            }
            raw_unk, sig_unk = _sign_wh(ev_unknown)
            r_wh_unk = b_client.post("/api/webhooks/stripe", content=raw_unk, headers={"Stripe-Signature": sig_unk})
            check(
                "Webhook for unready/missing user returns 500 for Stripe retry",
                r_wh_unk.status_code == 500,
                f"status={r_wh_unk.status_code}",
            )

            # Customer Portal session creation
            r_portal = b_client.post("/api/billing/portal", headers={"X-CSRF-Token": b_csrf})
            check(
                "POST /api/billing/portal returns Stripe portal URL",
                r_portal.status_code == 200 and "billing.stripe.com" in (r_portal.json().get("url") or ""),
                r_portal.text,
            )

            # Current active subscription canceled revokes PRO -> FREE
            mock_state["subs"]["sub_active_new"]["status"] = "canceled"
            ev_del = {
                "id": "evt_del_active",
                "type": "customer.subscription.deleted",
                "data": {
                    "object": {
                        "id": "sub_active_new",
                        "customer": "cus_mock_1",
                        "status": "canceled",
                        "metadata": {"user_id": str(b_user_id)},
                    }
                },
            }
            raw_del, sig_del = _sign_wh(ev_del)
            r_wh_del = b_client.post("/api/webhooks/stripe", content=raw_del, headers={"Stripe-Signature": sig_del})
            r_st_after_del = b_client.get("/api/billing/status")
            check(
                "Webhook customer.subscription.deleted revokes PRO to FREE",
                r_wh_del.status_code == 200 and r_st_after_del.json().get("is_pro") is False and r_st_after_del.json().get("plan_tier") == "FREE",
                f"st={r_st_after_del.text}",
            )
        finally:
            auditmal_server._get_stripe_client = orig_get_stripe_client
            for k, v in orig_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
    finally:
        auditmal_server.USER_DB_PATH = orig_user_db
        shutil.rmtree(tmp_dir, ignore_errors=True)

    print(f"\nVerification finished: {len(failures)} failure(s).")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
