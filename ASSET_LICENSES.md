# AuditMAL — Open-Source & Free-Use Asset Compliance Ledger

All icons, geometric motifs, typography, and charting libraries used in `auditmal_server.py` are strictly verified for legal free commercial and non-commercial use.

## 1. UI Iconography
- **Lucide Icons** (inline SVG paths in `<UiIcon />`)
  - **License**: ISC License (permissive; free for commercial and non-commercial use, no attribution required in UI).
  - **Source**: https://lucide.dev / https://github.com/lucide-icons/lucide

## 2. Islamic Geometric Motifs & Ticker Emblems
- **Rub el Hizb Brand Mark**, **12-Point Geometric Star Rosette**, **Girih Lattice Background**, and **Octagonal Ticker Monogram Badges**
  - **License**: Original mathematical/geometric SVG constructions created specifically for AuditMAL (public-domain traditional Islamic geometric forms; zero third-party copyright encumbrance).

## 3. Third-Party Corporate Logos Policy (Trademark Compliance)
- AuditMAL intentionally **does not** bundle, scrape, or hotlink copyrighted third-party corporate logos (e.g., Apple, NVIDIA, Costco).
- Instead, each security is represented by an original **Octagonal Ticker Monogram Badge** paired with a **Sector Icon** (ISC-licensed Lucide icon) to ensure 100% trademark and copyright compliance with zero brand-guideline or CDN licensing risk.

## 4. Typography
- **Source Serif 4** (Adobe) — SIL Open Font License 1.1 (free for commercial use).
- **Inter** (Rasmus Andersson) — SIL Open Font License 1.1 (free for commercial use).
- **JetBrains Mono** (JetBrains) — SIL Open Font License 1.1 (free for commercial use).

## 5. Frontend Libraries
- **React 18** — MIT License.
- **Tailwind CSS** — MIT License.
- **TradingView Lightweight Charts** — Apache License 2.0 (free for commercial use; attribution notice retained in library).

## 6. Company News & SEC Filings Reel (Copyright & ToS Compliance)
- **U.S. SEC EDGAR Official Submissions API** (`https://data.sec.gov/submissions/CIK{cik10}.json`)
  - **Legal Status**: U.S. Federal Government work in the **public domain** (17 U.S.C. § 105); zero copyright encumbrance. Queried with a compliant `User-Agent` header per SEC fair-access guidelines.
- **Google News Public RSS Syndication Feed** (`https://news.google.com/rss/search`)
  - **Legal Policy**: Strictly **factual metadata only** — headline title, publisher attribution, publication date, and direct outbound link (`target="_blank" rel="noopener noreferrer"`) to the original publisher.
  - **Prohibited Practices Avoided**: AuditMAL does **not** scrape paywalled articles, copy or display article body text or AI summaries of copyrighted articles, hotlink newsroom photography/thumbnails, or redistribute Yahoo Finance news feeds (`yf.Ticker.news`).
  - **UI Attribution**: A permanent attribution notice is rendered in the News Reel footer crediting U.S. SEC EDGAR and stating that all articles remain the property of their respective publishers.

