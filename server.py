#!/usr/bin/env python3
"""Project Narmada - river-water quality monitoring platform. Python standard library only."""
import csv, hashlib, io, json, math, mimetypes, os, random, re, secrets, sqlite3, statistics, time, urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

ROOT = Path(__file__).parent
STATIC = (ROOT / "static").resolve()
START = time.time()
PARAMS = {"ph": (0, 14), "do_mgl": (0, 30), "turbidity": (0, 5000), "flow": (0, 1e6), "temp_c": (-5, 60)}
DEFAULTS = {"ph_min": 6.5, "ph_max": 8.5, "do_min": 5, "turbidity_max": 10, "temp_c_max": 30}
RANK = {"viewer": 0, "analyst": 1, "admin": 2}
FAILS = {}
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL, salt TEXT, pw TEXT, role TEXT NOT NULL DEFAULT 'viewer', created TEXT);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE CASCADE, expires REAL);
CREATE TABLE IF NOT EXISTS stations(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, location TEXT, lat REAL, lon REAL, created TEXT);
CREATE TABLE IF NOT EXISTS readings(id INTEGER PRIMARY KEY, station_id INTEGER NOT NULL REFERENCES stations(id) ON DELETE CASCADE, ts TEXT NOT NULL, ph REAL, do_mgl REAL, turbidity REAL, flow REAL, temp_c REAL, note TEXT DEFAULT '', UNIQUE(station_id, ts));
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, station_id INTEGER REFERENCES stations(id) ON DELETE CASCADE, reading_id INTEGER, message TEXT, ts TEXT, ack INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts TEXT, user TEXT, action TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
CREATE INDEX IF NOT EXISTS ix_readings ON readings(station_id, ts);
"""

class Err(Exception):
    def __init__(self, code, msg): self.code, self.msg = code, msg

def db_path(): return os.environ.get("NARMADA_DB", str(ROOT / "narmada.db"))
def now(): return datetime.now(timezone.utc).isoformat(timespec="seconds")
def ival(x, d): return int(x) if str(x).isdigit() else d
def conn():
    c = sqlite3.connect(db_path(), timeout=10); c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON"); return c
def init():
    c = conn(); c.executescript(SCHEMA)
    for k, v in DEFAULTS.items(): c.execute("INSERT OR IGNORE INTO settings VALUES(?,?)", (k, str(v)))
    c.commit(); c.close()
def hashpw(pw, salt): return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000).hex()
def audit(c, who, action, detail=""): c.execute("INSERT INTO audit(ts,user,action,detail) VALUES(?,?,?,?)", (now(), who, action, str(detail)[:200]))
def need(u, r):
    if RANK[u["role"]] < r: raise Err(403, "Your role does not allow this action")
def num(v, lo, hi, name):
    if v in (None, ""): return None
    try: f = float(v)
    except (TypeError, ValueError): raise Err(400, f"{name} must be a number")
    if not math.isfinite(f) or not lo <= f <= hi: raise Err(400, f"{name} must be between {lo} and {hi}")
    return f
def ts_norm(v):
    if not v: return now()
    try: d = datetime.fromisoformat(str(v).strip().replace("Z", "+00:00"))
    except ValueError: raise Err(400, "Invalid time (use ISO 8601, e.g. 2026-12-08T10:30)")
    if d.tzinfo is None: d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc).isoformat(timespec="seconds")

def breaches(v, t):
    m = []
    if v.get("ph") is not None and not t["ph_min"] <= v["ph"] <= t["ph_max"]: m.append(f"pH {round(v['ph'], 2)} outside {t['ph_min']}-{t['ph_max']}")
    if v.get("do_mgl") is not None and v["do_mgl"] < t["do_min"]: m.append(f"Dissolved oxygen {round(v['do_mgl'], 2)} mg/L below {t['do_min']}")
    if v.get("turbidity") is not None and v["turbidity"] > t["turbidity_max"]: m.append(f"Turbidity {round(v['turbidity'], 2)} NTU above {t['turbidity_max']}")
    if v.get("temp_c") is not None and v["temp_c"] > t["temp_c_max"]: m.append(f"Temperature {round(v['temp_c'], 2)} C above {t['temp_c_max']}")
    return m
def settings(c): return {r["k"]: float(r["v"]) for r in c.execute("SELECT * FROM settings")}
def check(c, sid, rid, v, ts):
    for x in breaches(v, settings(c)): c.execute("INSERT INTO alerts(station_id,reading_id,message,ts) VALUES(?,?,?,?)", (sid, rid, x, ts))

def wqi(v, t):
    """Simplified water-quality index (0-100) from pH, DO, turbidity, temperature; weights renormalised over available values."""
    s = []
    if v.get("ph") is not None: s.append((max(0, 100 - max(t["ph_min"] - v["ph"], v["ph"] - t["ph_max"], 0) * 40), .25))
    if v.get("do_mgl") is not None: s.append((min(100, v["do_mgl"] / (max(t["do_min"], .1) * 1.8) * 100), .30))
    if v.get("turbidity") is not None: s.append((max(0, 100 - v["turbidity"] / max(t["turbidity_max"], .1) * 50), .25))
    if v.get("temp_c") is not None: s.append((max(0, min(100, 100 - (v["temp_c"] - (t["temp_c_max"] - 5)) * 100 / 15)), .20))
    return round(sum(a * w for a, w in s) / sum(w for _, w in s), 1) if s else None
def wqi_class(x): return "Unknown" if x is None else "Good" if x >= 80 else "Moderate" if x >= 60 else "Poor" if x >= 40 else "Very poor"

def predict(c):
    t = settings(c); out = []
    for s in c.execute("SELECT id,name FROM stations ORDER BY name"):
        rows = [dict(r) for r in c.execute("SELECT * FROM (SELECT * FROM readings WHERE station_id=? ORDER BY ts DESC LIMIT 30) ORDER BY ts", (s["id"],))]
        base = {"station": s["name"], "sid": s["id"], "n": len(rows), "ready": False}
        if len(rows) < 8: out.append(base); continue
        t0 = datetime.fromisoformat(rows[-1]["ts"]); fc = {24: {}, 48: {}, 72: {}}
        for p, (lo, hi) in PARAMS.items():
            pts = [((datetime.fromisoformat(r["ts"]) - t0).total_seconds() / 3600, r[p]) for r in rows if r[p] is not None]
            if len(pts) < 8: continue
            xm = statistics.fmean(x for x, _ in pts); ym = statistics.fmean(y for _, y in pts); den = sum((x - xm) ** 2 for x, _ in pts)
            if den == 0: continue
            b = sum((x - xm) * (y - ym) for x, y in pts) / den; a = ym - b * xm
            for h in fc: fc[h][p] = round(min(hi, max(lo, a + b * h)), 3)
        if not fc[24]: out.append(base); continue
        hz = [{"h": h, "values": v, "wqi": wqi(v, t), "breaches": breaches(v, t)} for h, v in fc.items()]
        for x in hz: x["class"] = wqi_class(x["wqi"])
        w = lambda x: x["wqi"] if x["wqi"] is not None else 100
        now_w = wqi(rows[-1], t); first = next((b for x in hz for b in x["breaches"]), None)
        risk = "High" if hz[0]["breaches"] or w(hz[0]) < 40 else "Medium" if first or any(w(x) < 60 for x in hz) else "Low"
        hist = [{"x": r["ts"], "y": wqi(r, t)} for r in rows if wqi(r, t) is not None] + [{"x": f"+{x['h']}h", "y": x["wqi"]} for x in hz if x["wqi"] is not None]
        txt = (f"WQI is {now_w} ({wqi_class(now_w)}) now and is projected at {hz[2]['wqi']} ({hz[2]['class']}) in 72 hours. "
               + (f"First projected limit breach: {first}. " if first else "No limit breaches are projected. ")
               + f"Based on a straight-line trend of the last {len(rows)} readings; rain, discharges and flow changes are not modelled.")
        out.append({**base, "ready": True, "latest": {p: rows[-1][p] for p in PARAMS}, "latest_wqi": now_w, "latest_class": wqi_class(now_w), "horizons": hz, "risk": risk, "history": hist, "explanation": txt})
    return out

NARMADA = [("Bhedaghat (Jabalpur)", "Upper Narmada, Madhya Pradesh", 23.13, 79.80), ("Narmadapuram (Hoshangabad)", "Madhya Pradesh", 22.75, 77.72), ("Handia", "Madhya Pradesh", 22.50, 76.99),
           ("Omkareshwar", "Madhya Pradesh", 22.24, 76.15), ("Maheshwar", "Madhya Pradesh", 22.18, 75.59), ("Barwani", "Madhya Pradesh", 22.03, 74.90), ("Bharuch", "Lower Narmada, Gujarat", 21.71, 72.99)]
SAT_DEFAULT = "https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}"
def csp():
    hosts = set()
    for u in (SAT_DEFAULT, os.environ.get("SAT_TILE_URL", ""), os.environ.get("SAT_TILE_URL_HISTORICAL", "")):
        p = urlparse(u)
        if p.scheme in ("http", "https") and p.netloc: hosts.add(f"{p.scheme}://{p.netloc}")
    return "default-src 'self'; img-src 'self' data: " + " ".join(sorted(hosts)) + "; frame-ancestors 'none'"

def add_reading(c, d):
    sid = d.get("station_id")
    if not c.execute("SELECT 1 FROM stations WHERE id=?", (sid,)).fetchone(): raise Err(404, "Station not found")
    vals = {k: num(d.get(k), lo, hi, k) for k, (lo, hi) in PARAMS.items()}
    if all(x is None for x in vals.values()): raise Err(400, "Enter at least one measurement")
    ts = ts_norm(d.get("ts"))
    try:
        cur = c.execute("INSERT INTO readings(station_id,ts,ph,do_mgl,turbidity,flow,temp_c,note) VALUES(?,?,?,?,?,?,?,?)", (sid, ts, *vals.values(), str(d.get("note") or "")[:300]))
    except sqlite3.IntegrityError: raise Err(409, "Duplicate: this station already has a reading at that time")
    check(c, sid, cur.lastrowid, vals, ts); return cur.lastrowid

def station_fields(b):
    name = str(b.get("name", "")).strip()
    if not 2 <= len(name) <= 80: raise Err(400, "Station name must be 2-80 characters")
    return name, str(b.get("location") or "")[:120], num(b.get("lat"), -90, 90, "Latitude"), num(b.get("lon"), -180, 180, "Longitude")

def insights(c):
    out = []
    for s in c.execute("SELECT id,name FROM stations"):
        rows = c.execute("SELECT * FROM (SELECT * FROM readings WHERE station_id=? ORDER BY ts DESC LIMIT 30) ORDER BY ts", (s["id"],)).fetchall()
        for p in PARAMS:
            ys = [r[p] for r in rows if r[p] is not None]
            if len(ys) < 8: continue
            base, last = ys[:-1], ys[-1]; sd = statistics.pstdev(base); mean = statistics.fmean(base)
            z = (last - mean) / sd if sd > 0 else 0.0
            n = len(ys); xm = (n - 1) / 2; ym = statistics.fmean(ys)
            slope = sum((i - xm) * (y - ym) for i, y in enumerate(ys)) / sum((i - xm) ** 2 for i in range(n))
            out.append({"station": s["name"], "param": p, "n": n, "latest": last, "mean": round(mean, 3), "z": round(z, 2), "anomaly": abs(z) > 2.5, "slope": round(slope, 4), "next_estimate": round(last + slope, 3)})
    return out

def dashboard(c):
    one = lambda q: c.execute(q).fetchone()[0]
    latest = [dict(r) for r in c.execute("SELECT s.id sid, s.name, (SELECT COUNT(*) FROM alerts WHERE station_id=s.id AND ack=0) open_alerts, r.ts, r.ph, r.do_mgl, r.turbidity, r.flow, r.temp_c FROM stations s LEFT JOIN readings r ON r.id=(SELECT id FROM readings WHERE station_id=s.id ORDER BY ts DESC LIMIT 1) ORDER BY s.name")]
    return {"stations": one("SELECT COUNT(*) FROM stations"), "readings": one("SELECT COUNT(*) FROM readings"), "open_alerts": one("SELECT COUNT(*) FROM alerts WHERE ack=0"), "demo": one("SELECT COUNT(*) FROM readings WHERE note LIKE '[DEMO]%'"), "latest": latest,
            "activity": [dict(r) for r in c.execute("SELECT ts,user,action,detail FROM audit ORDER BY id DESC LIMIT 10")]}

def ask_ai(c, question):
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key: raise Err(503, "AI assistant is not configured. Set ANTHROPIC_API_KEY on the server.")
    ctx = json.dumps({"latest": dashboard(c)["latest"], "insights": insights(c)[:40], "forecast": [{k: v for k, v in x.items() if k not in ("history", "explanation")} for x in predict(c)], "open_alerts": [dict(r) for r in c.execute("SELECT message,ts FROM alerts WHERE ack=0 ORDER BY id DESC LIMIT 20")]})
    body = json.dumps({"model": os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-5-5"), "max_tokens": 700,
        "system": "You are the analyst assistant for Project Narmada, a river-water monitoring app. Answer only from the JSON data provided, say when data is missing, and be concise.",
        "messages": [{"role": "user", "content": f"Data:\n{ctx}\n\nQuestion: {question[:1000]}"}]}).encode()
    req = urllib.request.Request("https://api.anthropic.com/v1/messages", body, {"content-type": "application/json", "x-api-key": key, "anthropic-version": "2023-06-01"})
    try:
        with urllib.request.urlopen(req, timeout=40) as r: data = json.load(r)
    except Exception as e: raise Err(502, f"AI request failed: {e}")
    return "".join(b.get("text", "") for b in data.get("content", []))

def demo(c):
    sts = c.execute("SELECT id FROM stations ORDER BY id").fetchall()
    if not sts: raise Err(400, "Add stations first")
    rnd = random.Random(); base = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0); n = 0
    for k, s in enumerate(sts):
        ph0, do0, tu0, tp0, fl0 = rnd.uniform(7.3, 8.1), rnd.uniform(6.2, 8.8), rnd.uniform(3, 8) + k * 1.1, rnd.uniform(21, 26), rnd.uniform(250, 900)
        worse = rnd.random() < .4
        for i in range(40):
            f = i / 39
            d = {"station_id": s["id"], "ts": (base - timedelta(hours=6 * (39 - i))).isoformat(timespec="seconds"), "note": "[DEMO] simulated",
                 "ph": round(ph0 + rnd.gauss(0, .12) + (.9 * f if worse else 0), 2), "do_mgl": round(max(1, do0 + rnd.gauss(0, .3) - (2.8 * f if worse else 0)), 2),
                 "turbidity": round(max(.5, tu0 + rnd.gauss(0, 1) + (9 * f if worse else 0)), 1), "flow": round(max(10, fl0 + rnd.gauss(0, 25)), 1), "temp_c": round(tp0 + 2 * math.sin(i / 4) + rnd.gauss(0, .4), 1)}
            try: add_reading(c, d); n += 1
            except Err as e:
                if e.code != 409: raise
    return n
def clear_demo(c):
    n = c.execute("SELECT COUNT(*) FROM readings WHERE note LIKE '[DEMO]%'").fetchone()[0]
    c.execute("DELETE FROM alerts WHERE reading_id IN (SELECT id FROM readings WHERE note LIKE '[DEMO]%')"); c.execute("DELETE FROM readings WHERE note LIKE '[DEMO]%'"); return n

def session(c, uid):
    tok = secrets.token_hex(32); c.execute("INSERT INTO sessions VALUES(?,?,?)", (tok, uid, time.time() + 604800))
    c.execute("DELETE FROM sessions WHERE expires<?", (time.time(),))
    sec = "; Secure" if os.environ.get("COOKIE_SECURE") == "1" else ""
    return 200, {"ok": True}, "application/json", [("Set-Cookie", f"nt={tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800{sec}")]

def current_user(h, c):
    m = re.search(r"(?:^|;\s*)nt=([0-9a-f]+)", h.headers.get("Cookie", ""))
    if m:
        r = c.execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>?", (m.group(1), time.time())).fetchone()
        if r: return r
    raise Err(401, "Please sign in")

def route(h, c, m, path, qs, b):
    P = path[5:].strip("/").split("/"); g = lambda k, d="": qs.get(k, [d])[0]
    if P == ["health"]: return {"ok": True, "ai": bool(os.environ.get("ANTHROPIC_API_KEY")), "uptime_s": int(time.time() - START), "db_kb": os.path.getsize(db_path()) // 1024}
    if P == ["register"] and m == "POST":
        email = str(b.get("email", "")).strip().lower(); name = str(b.get("name", "")).strip(); pw = str(b.get("password", ""))
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or len(name) < 2 or len(pw) < 8: raise Err(400, "Enter a valid email, a name, and a password of 8+ characters")
        first = c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0; salt = secrets.token_hex(16)
        try: cur = c.execute("INSERT INTO users(email,name,salt,pw,role,created) VALUES(?,?,?,?,?,?)", (email, name[:80], salt, hashpw(pw, salt), "admin" if first else "viewer", now()))
        except sqlite3.IntegrityError: raise Err(409, "That email is already registered")
        audit(c, email, "registered"); return session(c, cur.lastrowid)
    if P == ["login"] and m == "POST":
        email = str(b.get("email", "")).strip().lower(); key = h.client_address[0] + email
        f = [t for t in FAILS.get(key, []) if t > time.time() - 900]
        if len(f) >= 5: raise Err(429, "Too many attempts. Try again in 15 minutes.")
        r = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if not (r and secrets.compare_digest(hashpw(str(b.get("password", "")), r["salt"]), r["pw"])):
            FAILS[key] = f + [time.time()]; raise Err(401, "Email or password is incorrect")
        FAILS.pop(key, None); audit(c, email, "signed in"); return session(c, r["id"])
    u = current_user(h, c)
    if P == ["logout"]:
        c.execute("DELETE FROM sessions WHERE user_id=?", (u["id"],)); return {"ok": True}
    if P == ["me"]: return {k: u[k] for k in ("id", "name", "email", "role")}
    if P == ["dashboard"]: return dashboard(c)
    if P == ["insights"]: return insights(c)
    if P == ["predict"]: return predict(c)
    if P == ["config"]: return {"sat_url": os.environ.get("SAT_TILE_URL") or SAT_DEFAULT, "sat_url_old": os.environ.get("SAT_TILE_URL_HISTORICAL", "")}
    if P == ["stations", "preset"] and m == "POST":
        need(u, 1); n = 0
        for name, loc, lat, lon in NARMADA:
            n += c.execute("INSERT OR IGNORE INTO stations(name,location,lat,lon,created) VALUES(?,?,?,?,?)", (name, loc, lat, lon, now())).rowcount
        audit(c, u["email"], "added Narmada preset stations", n); return {"added": n}
    if P == ["assistant"] and m == "POST":
        q = str(b.get("question", "")).strip()
        if not q: raise Err(400, "Type a question first")
        return {"answer": ask_ai(c, q)}
    if P[0] == "stations":
        sid = ival(P[1], None) if len(P) > 1 else None
        if m == "GET": return [dict(r) for r in c.execute("SELECT s.*, (SELECT COUNT(*) FROM readings WHERE station_id=s.id) readings FROM stations s ORDER BY name")]
        if m == "POST":
            need(u, 1); name, loc, lat, lon = station_fields(b)
            try: cur = c.execute("INSERT INTO stations(name,location,lat,lon,created) VALUES(?,?,?,?,?)", (name, loc, lat, lon, now()))
            except sqlite3.IntegrityError: raise Err(409, "A station with that name already exists")
            audit(c, u["email"], "added station", name); return {"id": cur.lastrowid}
        if m == "PUT" and sid:
            need(u, 1); name, loc, lat, lon = station_fields(b)
            try: c.execute("UPDATE stations SET name=?,location=?,lat=?,lon=? WHERE id=?", (name, loc, lat, lon, sid))
            except sqlite3.IntegrityError: raise Err(409, "A station with that name already exists")
            audit(c, u["email"], "edited station", name); return {"ok": True}
        if m == "DELETE" and sid:
            need(u, 2); c.execute("DELETE FROM stations WHERE id=?", (sid,)); audit(c, u["email"], "deleted station", sid); return {"ok": True}
    if P == ["demo"] and m in ("POST", "DELETE"):
        need(u, 1)
        if m == "POST": n = demo(c); audit(c, u["email"], "added demo data", n); return {"added": n}
        n = clear_demo(c); audit(c, u["email"], "removed demo data", n); return {"removed": n}
    if P[0] == "readings":
        if m == "GET":
            w, a = ["1=1"], []
            if g("station").isdigit(): w.append("r.station_id=?"); a.append(int(g("station")))
            if g("q"): w.append("(r.note LIKE ? OR s.name LIKE ?)"); a += [f"%{g('q')}%"] * 2
            sort = g("sort", "ts") if g("sort", "ts") in ("ts", *PARAMS) else "ts"; d = "ASC" if g("dir") == "asc" else "DESC"
            per = min(max(ival(g("per", "25"), 25), 1), 500); page = max(ival(g("page", "1"), 1), 1)
            base = f"FROM readings r JOIN stations s ON s.id=r.station_id WHERE {' AND '.join(w)}"
            total = c.execute("SELECT COUNT(*) " + base, a).fetchone()[0]
            items = [dict(r) for r in c.execute(f"SELECT r.*, s.name station {base} ORDER BY r.{sort} {d} LIMIT ? OFFSET ?", a + [per, (page - 1) * per])]
            return {"items": items, "total": total, "page": page, "per": per}
        if m == "POST": need(u, 1); rid = add_reading(c, b); audit(c, u["email"], "added reading", rid); return {"id": rid}
        if m == "DELETE" and len(P) > 1: need(u, 1); c.execute("DELETE FROM readings WHERE id=?", (ival(P[1], 0),)); audit(c, u["email"], "deleted reading", P[1]); return {"ok": True}
    if P == ["import"] and m == "POST":
        need(u, 1); rows = list(csv.DictReader(io.StringIO(str(b.get("csv", "")))))[:5000]; added = dup = bad = 0; errs = []
        for row in rows:
            row = {(k or "").strip().lower(): (v if isinstance(v, str) else "") for k, v in row.items()}
            name = row.get("station", "").strip()[:80]
            if len(name) < 2: bad += 1; continue
            s = c.execute("SELECT id FROM stations WHERE name=?", (name,)).fetchone()
            sid = s["id"] if s else c.execute("INSERT INTO stations(name,created) VALUES(?,?)", (name, now())).lastrowid
            try: add_reading(c, {**row, "station_id": sid}); added += 1
            except Err as e:
                if e.code == 409: dup += 1
                else:
                    bad += 1
                    if len(errs) < 5: errs.append(f"{name} {row.get('ts', '')}: {e.msg}")
        audit(c, u["email"], "imported CSV", f"{added} added, {dup} duplicates, {bad} rejected"); return {"added": added, "duplicates": dup, "rejected": bad, "errors": errs}
    if P == ["export"]:
        rows = c.execute("SELECT s.name station, r.ts, r.ph, r.do_mgl, r.turbidity, r.flow, r.temp_c, r.note FROM readings r JOIN stations s ON s.id=r.station_id ORDER BY s.name, r.ts").fetchall()
        if g("fmt") == "json": return 200, json.dumps([dict(r) for r in rows]).encode(), "application/json", [("Content-Disposition", "attachment; filename=narmada-readings.json")]
        out = io.StringIO(); w = csv.writer(out); w.writerow(["station", "ts", "ph", "do_mgl", "turbidity", "flow", "temp_c", "note"])
        for r in rows: w.writerow([("'" + v) if isinstance(v, str) and v and v[0] in "=+-@" else v for v in r])
        return 200, out.getvalue().encode(), "text/csv", [("Content-Disposition", "attachment; filename=narmada-readings.csv")]
    if P[0] == "alerts":
        if m == "GET": return [dict(r) for r in c.execute("SELECT a.*, s.name station FROM alerts a LEFT JOIN stations s ON s.id=a.station_id ORDER BY a.ack, a.id DESC LIMIT 200")]
        if P == ["alerts", "ack-all"]: need(u, 1); c.execute("UPDATE alerts SET ack=1"); return {"ok": True}
        if len(P) == 3 and P[2] == "ack": need(u, 1); c.execute("UPDATE alerts SET ack=1 WHERE id=?", (ival(P[1], 0),)); return {"ok": True}
    if P == ["settings"]:
        if m == "GET": return {r["k"]: float(r["v"]) for r in c.execute("SELECT * FROM settings")}
        if m == "PUT":
            need(u, 2)
            for k in DEFAULTS:
                if k in b: c.execute("UPDATE settings SET v=? WHERE k=?", (str(num(b[k], -1000, 1e6, k)), k))
            audit(c, u["email"], "changed thresholds"); return {"ok": True}
    if P[0] == "users":
        need(u, 2)
        if m == "GET": return [dict(r) for r in c.execute("SELECT id,email,name,role,created FROM users ORDER BY id")]
        if m == "PUT" and len(P) == 2:
            if b.get("role") not in RANK: raise Err(400, "Unknown role")
            if ival(P[1], 0) == u["id"]: raise Err(400, "You cannot change your own role")
            c.execute("UPDATE users SET role=? WHERE id=?", (b["role"], ival(P[1], 0))); audit(c, u["email"], "changed role", f"user {P[1]} -> {b['role']}"); return {"ok": True}
    if P == ["audit"]: need(u, 2); return [dict(r) for r in c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200")]
    if P == ["backup"]:
        need(u, 2); data = {"version": 1, "stations": [dict(r) for r in c.execute("SELECT * FROM stations")], "readings": [dict(r) for r in c.execute("SELECT * FROM readings")], "settings": {r["k"]: r["v"] for r in c.execute("SELECT * FROM settings")}}
        return 200, json.dumps(data).encode(), "application/json", [("Content-Disposition", "attachment; filename=narmada-backup.json")]
    if P == ["restore"] and m == "POST":
        need(u, 2)
        if b.get("version") != 1 or not isinstance(b.get("stations"), list) or not isinstance(b.get("readings"), list): raise Err(400, "This is not a Narmada backup file")
        try:
            for t in ("alerts", "readings", "stations"): c.execute(f"DELETE FROM {t}")
            for s in b["stations"]: c.execute("INSERT INTO stations(id,name,location,lat,lon,created) VALUES(?,?,?,?,?,?)", tuple(s.get(k) for k in ("id", "name", "location", "lat", "lon", "created")))
            for r in b["readings"]: c.execute("INSERT INTO readings(id,station_id,ts,ph,do_mgl,turbidity,flow,temp_c,note) VALUES(?,?,?,?,?,?,?,?,?)", tuple(r.get(k) for k in ("id", "station_id", "ts", "ph", "do_mgl", "turbidity", "flow", "temp_c", "note")))
            for k in DEFAULTS:
                if k in (b.get("settings") or {}): c.execute("UPDATE settings SET v=? WHERE k=?", (str(float(b["settings"][k])), k))
        except (TypeError, ValueError, sqlite3.Error): raise Err(400, "Backup file is malformed; nothing was changed")
        audit(c, u["email"], "restored backup", f"{len(b['stations'])} stations, {len(b['readings'])} readings"); return {"ok": True}
    raise Err(404, "Not found")

class H(BaseHTTPRequestHandler):
    server_version = "Narmada"
    def log_message(self, *a): pass
    def send(self, code, body, ctype="application/json", extra=()):
        if not isinstance(body, bytes): body = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff"); self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", csp())
        for k, v in extra: self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)
    def static(self, p):
        f = (STATIC / (p.lstrip("/") or "index.html")).resolve()
        if STATIC not in f.parents or not f.is_file(): f = STATIC / "index.html"
        self.send(200, f.read_bytes(), mimetypes.guess_type(f.name)[0] or "application/octet-stream")
    def handle_(self, m):
        u = urlparse(self.path)
        if not u.path.startswith("/api/"):
            return self.static(u.path) if m == "GET" else self.send(405, {"error": "Method not allowed"})
        c = conn()
        try:
            n = ival(self.headers.get("Content-Length") or 0, 0)
            if n > 5_000_000: raise Err(413, "Request too large")
            raw = self.rfile.read(n) if n else b""; body = {}
            if raw:
                if "json" not in self.headers.get("Content-Type", ""): raise Err(415, "JSON required")
                try: body = json.loads(raw)
                except ValueError: raise Err(400, "Invalid JSON")
                if not isinstance(body, dict): raise Err(400, "JSON object required")
            res = route(self, c, m, u.path, parse_qs(u.query), body); c.commit()
            self.send(*res) if isinstance(res, tuple) else self.send(200, res)
        except Err as e: c.rollback(); self.send(e.code, {"error": e.msg})
        except Exception as e: c.rollback(); print("ERROR", repr(e)); self.send(500, {"error": "Internal server error"})
        finally: c.close()
    do_GET = lambda self: self.handle_("GET")
    do_POST = lambda self: self.handle_("POST")
    do_PUT = lambda self: self.handle_("PUT")
    do_DELETE = lambda self: self.handle_("DELETE")

def load_env():
    p = ROOT / ".env"
    if p.is_file():
        for line in p.read_text().splitlines():
            if "=" in line and not line.strip().startswith("#"):
                k, v = line.split("=", 1); os.environ.setdefault(k.strip(), v.strip())

if __name__ == "__main__":
    load_env(); init()
    host, port = os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", 8000))
    print(f"Project Narmada running at http://{host}:{port}")
    ThreadingHTTPServer((host, port), H).serve_forever()
