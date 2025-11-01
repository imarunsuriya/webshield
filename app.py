import os
import csv
import io
import json
from datetime import datetime, timezone, timedelta

from flask import Flask, render_template, request, redirect, url_for, abort, make_response, flash, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, current_user, login_required
from werkzeug.security import generate_password_hash, check_password_hash

from webshield.scanner import run_scan, normalize_url

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("WEBSHIELD_SECRET_KEY", "dev-secret-change-me")
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///webshield.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"


class Scan(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    input_url = db.Column(db.String(512), nullable=False)
    final_url = db.Column(db.String(512))
    status = db.Column(db.Integer)
    response_time_ms = db.Column(db.Integer)
    error = db.Column(db.Text)
    score = db.Column(db.Integer)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    report_json = db.Column(db.Text, nullable=False)


class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)

    def set_password(self, password: str):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password(self.password_hash, password)


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


with app.app_context():
    db.create_all()
    admin_user = os.environ.get("WEBSHIELD_ADMIN_USER", "admin")
    admin_pass = os.environ.get("WEBSHIELD_ADMIN_PASSWORD")
    u = User.query.filter_by(username=admin_user).first()
    if not u:
        u = User(username=admin_user)
        u.set_password(admin_pass or "admin123")
        db.session.add(u)
        db.session.commit()


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    raw_url = request.form.get("target_url", "").strip()
    if not raw_url:
        return redirect(url_for("index"))
    url = normalize_url(raw_url)
    report = run_scan(url)
    row = Scan(
        input_url=report.get("input"),
        final_url=report.get("final_url"),
        status=report.get("status"),
        response_time_ms=report.get("response_time_ms"),
        error=report.get("error"),
        score=report.get("score"),
        report_json=json.dumps(report)
    )
    db.session.add(row)
    db.session.commit()
    return render_template("report.html", report=report, when=row.created_at)


@app.route("/history", methods=["GET"])
@login_required
def history():
    scans = Scan.query.order_by(Scan.created_at.desc()).limit(1000).all()
    return render_template("history.html", scans=scans)


@app.route("/report/<int:scan_id>", methods=["GET"])
@login_required
def report_detail(scan_id: int):
    row = Scan.query.get_or_404(scan_id)
    report = json.loads(row.report_json)
    return render_template("report.html", report=report, when=row.created_at)


# -------- Auth --------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = User.query.filter_by(username=username).first()
        if user:
            login_user(user)
            flash("Logged in successfully.", "ok")
            next_url = request.args.get("next") or url_for("history")
            return redirect(next_url)
        flash("Invalid username or password.", "err")
    return render_template("login.html")


@app.route("/logout")
def logout():
    if current_user.is_authenticated:
        logout_user()
        flash("Logged out.", "ok")
    return redirect(url_for("index"))


# -------- Exports --------
@app.route("/export/history.csv")
@login_required
def export_history_csv():
    rows = Scan.query.order_by(Scan.created_at.desc()).all()
    si = io.StringIO()
    writer = csv.writer(si)
    writer.writerow(["created_at_utc", "input_url", "final_url", "status", "response_time_ms", "score", "error"])
    for r in rows:
        writer.writerow([
            (r.created_at or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M:%S"),
            r.input_url or "",
            r.final_url or "",
            r.status if r.status is not None else "",
            r.response_time_ms if r.response_time_ms is not None else "",
            r.score if r.score is not None else "",
            (r.error or "").replace("\n", " ").replace("\r", " ")
        ])
    resp = make_response(si.getvalue())
    resp.headers["Content-Type"] = "text/csv"
    resp.headers["Content-Disposition"] = "attachment; filename=webshield_history.csv"
    return resp


@app.route("/export/history.json")
@login_required
def export_history_json():
    rows = Scan.query.order_by(Scan.created_at.desc()).all()
    data = []
    for r in rows:
        try:
            rep = json.loads(r.report_json)
        except Exception:
            rep = {}
        rep["_meta"] = {
            "scan_id": r.id,
            "created_at_utc": (r.created_at or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M:%S")
        }
        data.append(rep)
    resp = make_response(json.dumps(data, indent=2))
    resp.headers["Content-Type"] = "application/json"
    resp.headers["Content-Disposition"] = "attachment; filename=webshield_history.json"
    return resp


@app.route("/export/report/<int:scan_id>.json")
@login_required
def export_single_report_json(scan_id: int):
    r = Scan.query.get_or_404(scan_id)
    try:
        data = json.loads(r.report_json)
    except Exception:
        data = {}
    data["_meta"] = {
        "scan_id": r.id,
        "created_at_utc": (r.created_at or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M:%S")
    }
    resp = make_response(json.dumps(data, indent=2))
    resp.headers["Content-Type"] = "application/json"
    resp.headers["Content-Disposition"] = f"attachment; filename=webshield_report_{scan_id}.json"
    return resp


# -------- Dashboard & Stats API --------
@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/stats")
@login_required
def api_stats():
    # Last 14 days: counts and avg score
    today = datetime.now(timezone.utc).date()
    start = today - timedelta(days=13)
    days = [(start + timedelta(days=i)) for i in range(14)]
    series = []
    for d in days:
        day_start = datetime(d.year, d.month, d.day, tzinfo=timezone.utc)
        day_end = day_start + timedelta(days=1)
        rows = Scan.query.filter(Scan.created_at >= day_start, Scan.created_at < day_end).all()
        count = len(rows)
        avg = round(sum((r.score or 0) for r in rows) / count, 2) if count else 0
        series.append({"date": d.isoformat(), "count": count, "avg_score": avg})

    # Top missing headers (overall)
    header_counts = {}
    rows = Scan.query.order_by(Scan.created_at.desc()).limit(500).all()
    for r in rows:
        try:
            rep = json.loads(r.report_json)
        except Exception:
            continue
        for f in rep.get("security_headers", []):
            if f.get("present") is False:
                name = f.get("name") or "Unknown"
                header_counts[name] = header_counts.get(name, 0) + 1

    top_missing = sorted([{"name": k, "count": v} for k, v in header_counts.items()], key=lambda x: x["count"], reverse=True)[:8]

    return jsonify({"series": series, "top_missing": top_missing})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
