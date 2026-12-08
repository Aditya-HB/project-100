# Project Narmada

River water-quality monitoring platform. Record pH, dissolved oxygen, turbidity, flow and temperature per station; get threshold alerts; see statistics and trends; export and back up your data.

**Zero dependencies:** Python 3.9+ standard library and a plain HTML/CSS/JS frontend. No `pip install` or `npm install`.

## Run
```
python server.py          # http://127.0.0.1:8000
python -m unittest discover -s tests -v
```
The first account you create becomes administrator; later accounts start as *viewer* and are promoted in **Admin**.

## Features
- Accounts with PBKDF2 password hashing, HttpOnly SameSite sessions, login rate limiting, roles (viewer / analyst / admin)
- Stations and readings: add, edit, delete, validation, duplicate rejection, search, sort, pagination
- Threshold alerts (editable by admin) with acknowledge flow
- Dashboard with per-station status, SVG trend chart, activity timeline
- Insights: unusual-value detection (z-score) and straight-line trend per station and parameter
- AI assistant (real Claude API call, only when `ANTHROPIC_API_KEY` is set on the server)
- CSV import, CSV/JSON export, JSON backup and restore, printable report (use Print > Save as PDF)
- Audit log, health panel, dark/light theme, responsive layout

## Deploy
The app stores data in a SQLite file, so it needs a host with a **persistent disk**: a VPS, Render, Railway or Fly.io (use the included `Dockerfile` and mount a volume at `/data`). GitHub Pages and Vercel cannot run it.
Set `HOST=0.0.0.0`, `COOKIE_SECURE=1` behind HTTPS, and put a reverse proxy with TLS in front.

## Limitations
No native PDF generation, email or SMS alerts, or live sensor feeds. Alerts are not included in backups. Alert thresholds are generic defaults; set them to the standards you use.

## Predictions, Digital twin, Satellite
- **Predictions:** 24/48/72 h forecasts per station (straight-line trend of the last 30 readings), a simplified WQI, risk level and a plain-language explanation. "Explain with AI" uses the Claude API when `ANTHROPIC_API_KEY` is set.
- **Digital twin:** rotatable pseudo-3D river drawn on a canvas (no WebGL), stations from your data, alert/high-risk stations marked as hotspots, and an illustrative spill and cleanup simulation. "Add 7 Narmada stations" loads approximate town positions; no readings are invented.
- **Satellite:** real imagery tiles around each station (Esri World Imagery by default, needs internet in the browser; keep the attribution). Older-imagery slider works when `SAT_TILE_URL_HISTORICAL` is set. Land-use change detection is not included.
