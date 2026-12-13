# AGENTS.md

Permanent rules and invariants for working in the AuditMAL repository.

## Architecture
- **Single-file application**: Keep the entire FastAPI backend and React frontend in `auditmal_server.py`. Do not split into separate frontend build pipelines or multi-file app structures unless explicitly requested.

## Verification & Git Workflow
- **Mandatory pre-commit check**: Always run the following command and ensure it passes before committing any changes:
  ```bash
  python3 -m py_compile auditmal_server.py && python3 verify_auditmal.py
  ```
- **Commit identity**: Always commit using the author/committer identity:
  ```
  AuditMAL <auditmal@users.noreply.github.com>
  ```

## UI & Visual Design
- **Aesthetic**: Preserve the obsidian, emerald, and brushed-gold visual theme.
- **No pill buttons**: Avoid rounded pill-style buttons.
- **No AI-slop styling**: Do not add generic gradients, neon glows, or decorative blur/glow effects.
- **Navigation**: Use underline tabs and clean text links.

## Domain & Feature Invariants
- **Charting (`TradingViewOHLCVChart`)**: Keep `TradingViewOHLCVChart` edge-locked with both `fixLeftEdge` and `fixRightEdge` enabled.
- **Commodities & Gold**: Preserve the commodity futures prohibition notice and keep gold pricing displayed across per-oz, per-gram, per-kg, and Nisab.
- **Ethics Scoring & Approved List**:
  - Keep the Ethics score for `TXN`, `ADI`, and `MCHP` as `null` (`N/A`).
  - Do not remove `AMD` from the approved list.
