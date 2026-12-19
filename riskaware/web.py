"""Flask web dashboard."""
import hmac
import secrets
from functools import wraps
from io import BytesIO

from flask import Flask, abort, flash, redirect, render_template, request, send_file, session, url_for

from . import ai_summary, storage
from .assessment import run_assessment
from .config import load_settings
from .report import build_pdf, label
from .wazuh import get_client


def create_app(settings=None):
    settings = settings or load_settings()
    if not settings.admin_password:
        raise SystemExit("ADMIN_PASSWORD is not set. Copy .env.example to .env and choose a password.")

    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=settings.secret_key,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        MAX_CONTENT_LENGTH=1 * 1024 * 1024,
    )

    # ---------- security helpers ----------
    def login_required(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if not session.get("user"):
                return redirect(url_for("login", next=request.path))
            return view(*args, **kwargs)
        return wrapper

    @app.before_request
    def csrf_protect():
        session.setdefault("csrf", secrets.token_hex(16))
        if request.method == "POST":
            token = request.form.get("csrf", "")
            if not hmac.compare_digest(token, session["csrf"]):
                abort(400, "Invalid form token - reload the page and try again.")

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'"
        return resp

    app.jinja_env.filters["label"] = label

    @app.context_processor
    def inject():
        return {"csrf": session.get("csrf", ""), "demo_mode": settings.demo_mode,
                "ai_enabled": bool(settings.openai_api_key)}

    # ---------- routes ----------
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            ok_user = hmac.compare_digest(request.form.get("username", ""), settings.admin_username)
            ok_pass = hmac.compare_digest(request.form.get("password", ""), settings.admin_password)
            if ok_user and ok_pass:
                session.clear()
                session["user"] = settings.admin_username
                nxt = request.args.get("next", "")
                return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("dashboard"))
            flash("Wrong username or password.")
        return render_template("login.html")

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    @login_required
    def dashboard():
        recent = storage.history(settings.db_path, limit=1)
        latest = storage.get(settings.db_path, recent[0]["id"]) if recent else None
        return render_template("dashboard.html", latest=latest)

    @app.post("/assess")
    @login_required
    def assess():
        try:
            assessment = run_assessment(get_client(settings), settings)
        except Exception as exc:
            flash(f"Assessment failed: {exc}")
            return redirect(url_for("dashboard"))
        new_id = storage.save(settings.db_path, assessment)
        return redirect(url_for("assessment", assessment_id=new_id))

    @app.get("/assessment/<int:assessment_id>")
    @login_required
    def assessment(assessment_id):
        data = storage.get(settings.db_path, assessment_id) or abort(404)
        return render_template("assessment.html", a=data)

    @app.post("/assessment/<int:assessment_id>/ai-summary")
    @login_required
    def make_ai_summary(assessment_id):
        data = storage.get(settings.db_path, assessment_id) or abort(404)
        try:
            text = ai_summary.generate(data, settings.openai_api_key, settings.openai_model)
            storage.set_ai_summary(settings.db_path, assessment_id, text)
        except Exception as exc:
            flash(f"AI summary failed: {exc}")
        return redirect(url_for("assessment", assessment_id=assessment_id))

    @app.get("/assessment/<int:assessment_id>/report.pdf")
    @login_required
    def report(assessment_id):
        data = storage.get(settings.db_path, assessment_id) or abort(404)
        return send_file(BytesIO(build_pdf(data)), mimetype="application/pdf", as_attachment=True,
                         download_name=f"riskaware-report-{assessment_id}.pdf")

    @app.get("/history")
    @login_required
    def history():
        return render_template("history.html", rows=storage.history(settings.db_path))

    return app
