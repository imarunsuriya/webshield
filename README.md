# 🛡️ WebShield — Flask-Based Web App Vulnerability Scanner & Dashboard

WebShield is a **Python 3.9 + Flask** web app that performs **safe, passive security checks** on a target website and presents the findings in a clean dashboard. It’s designed for **final‑year/academic projects** and quick demos — not as a full penetration testing suite.

> **Important**: Only scan websites that **you own** or **have explicit permission** to test.

---

## ✨ Features

- **Passive checks only** (single HTTP GET + metadata analysis)
- **HTTP Security Headers**: HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy (with suggestions)
- **TLS snapshot**: Negotiated TLS version, certificate issuer, expiry (if `:443` reachable)
- **Cookie flags**: `Secure`, `HttpOnly`, `SameSite`
- **Mixed content**: Detects `http://` subresources on HTTPS pages
- **Score**: Simple 0–100 score with weighted deductions
- **History dashboard**: Stores past scans in **SQLite**
- **Auth**: Login/Logout (Flask‑Login); history and exports are protected
- **Exports**: CSV and JSON (all scans + single report JSON)
- **UI**: Clean, fully responsive **Bootstrap 5** interface

---

## 🧱 Tech Stack

- **Backend**: Python 3.9, Flask, Flask‑SQLAlchemy, Flask‑Login
- **DB**: SQLite (file: `webshield.db`)
- **HTTP**: `requests`, `beautifulsoup4`
- **UI**: Bootstrap 5 (CDN), small CSS overrides

---

## 📁 Project Structure

```
webshield/
├─ app.py
├─ requirements.txt
├─ webshield/
│  ├─ __init__.py
│  └─ scanner.py
├─ templates/
│  ├─ base.html
│  ├─ index.html
│  ├─ report.html
│  ├─ history.html
│  └─ login.html
└─ static/
   ├─ styles.css
   └─ app.js
```

---

## ✅ Prerequisites

- **Python 3.9**
- Internet access (for scanning and Bootstrap CDN)

> Works on **Ubuntu/Linux**, **macOS**, and **Windows**.

---

## 🚀 Quick Start

### Linux / macOS
```bash
cd webshield
python3.9 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# (recommended) set secrets for production-like security
export WEBSHIELD_SECRET_KEY="change-this-to-a-long-random-string"
export WEBSHIELD_ADMIN_USER="admin"
export WEBSHIELD_ADMIN_PASSWORD="strong-password"

python app.py
```

### Windows (PowerShell)
```powershell
cd webshield
python3.9 -m venv venv
.env\Scripts\Activate.ps1
pip install -r requirements.txt

# (recommended) set env vars
setx WEBSHIELD_SECRET_KEY "change-this-to-a-long-random-string"
setx WEBSHIELD_ADMIN_USER "admin"
setx WEBSHIELD_ADMIN_PASSWORD "strong-password"

python app.py
```

Open **http://127.0.0.1:5000** in your browser.

---

## 🔐 Authentication

- A default user is seeded on first run:
  - **Username**: `admin`
  - **Password**: `admin123` (override with `WEBSHIELD_ADMIN_PASSWORD`)
- Auth protects: **/history**, **/report/<id>**, **/export/** routes.
- Change the secret and password via environment variables in production.

---

## 🗃️ Data & Storage

- SQLite file: `webshield/webshield.db`
- Table **Scan** stores: URL, status, response time, score, timestamp, raw report JSON.

---

## 🧪 How to Use

1. Go to **Home**, enter a target like `example.com` or `https://python.org`, click **Run Scan**.
2. Review the **score** and sections:
   - **Security Headers** (with suggestions to fix)
   - **Cookies** (flag checks)
   - **TLS** (if reachable on 443)
   - **Mixed Content**
3. Login and open **History** to review previous scans.
4. Export data:
   - **CSV**: `/export/history.csv`
   - **JSON (all)**: `/export/history.json`
   - **JSON (single)**: `/export/report/<scan_id>.json`

---

## ⚙️ Configuration (Env Vars)

| Variable | Purpose | Default |
|---|---|---|
| `WEBSHIELD_SECRET_KEY` | Flask session key | `"dev-secret-change-me"` |
| `WEBSHIELD_ADMIN_USER` | Initial admin username | `"admin"` |
| `WEBSHIELD_ADMIN_PASSWORD` | Initial admin password | `"admin123"` |

> Set these before `python app.py` for security.

---

## 🧩 Extend: Add a New Check

All checks live in **`webshield/scanner.py`**. Typical pattern:

```python
def my_check(headers_or_html_or_resp):
    # analyze and return a dict or list of findings
    return {"ok": True, "detail": "…”}

def run_scan(url: str) -> dict:
    final_url, status, headers, html, elapsed_ms, err, resp = fetch(url)
    # ...
    more = my_check(headers)  # or html/resp
    result = {
        # existing fields…
        "my_check": more,
    }
    result["score"] -= 5 if not more["ok"] else 0
    return result
```

Render it in a new section inside `templates/report.html`.

---

## 🚢 Deployment (Optional)

### Gunicorn + Nginx (Linux)
```bash
pip install gunicorn
gunicorn -w 2 -b 0.0.0.0:8000 app:app
```
- Put Nginx in front for TLS, compression, and static caching.
- Set `WEBSHIELD_SECRET_KEY` and admin credentials in the service environment.

### Windows
- Use `waitress`:
```powershell
pip install waitress
waitress-serve --port=8000 app:app
```

---

## 🧰 Troubleshooting

- **`ImportError: No module named …`** → Activate your **venv** and `pip install -r requirements.txt`.
- **Cannot reach TLS info** → The host might block direct sockets or not have `:443` open.
- **Bootstrap not loading** → Check internet connectivity (CDN). You can self-host Bootstrap if needed.
- **Login fails after setting env vars** → Close and reopen the terminal/session so the variables take effect.

---

## ⚖️ Legal / Ethics

- WebShield sends a single GET request and reads response metadata/HTML.  
- **Do not** use this tool on systems without explicit permission.
- The authors are **not responsible** for misuse or damages.

---

## 🗺️ Roadmap (nice-to-have)

- PDF export of single report
- HTTP→HTTPS enforcement check + HSTS preload hints
- Cache-Control checks for sensitive pages
- Directory listing detection on common paths
- Role-based users (admin/viewer)
- Charts on the dashboard (scores over time, top issues)

---

## 📜 License

**MIT License** — feel free to use and modify for educational purposes. Consider adding your name and year.

```text
MIT License

Copyright (c) 2025

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

[...standard MIT text omitted for brevity...]
```