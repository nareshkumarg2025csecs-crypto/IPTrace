import hmac
import ipaddress
import os
from datetime import datetime, timedelta, timezone
from functools import wraps

from dotenv import load_dotenv
from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect
from google.auth.exceptions import GoogleAuthError
from google.api_core.exceptions import GoogleAPIError
import requests

from firebase_config import get_firestore_client
from geolocation import lookup_ip

load_dotenv()
csrf = CSRFProtect()
limiter = Limiter(key_func=get_remote_address, default_limits=["120 per hour"])
_TRUSTED_RENDER_INGRESS_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    )
)


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.getenv("FLASK_SECRET_KEY", ""),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "true").lower() == "true",
        WTF_CSRF_TIME_LIMIT=3600,
        RENDER_ENVIRONMENT=os.getenv("RENDER", "").lower() == "true",
        FIRESTORE_PROJECT_ID=os.getenv("FIREBASE_PROJECT_ID", "fetch-1e487"),
        ADMIN_USERNAME=os.getenv("ADMIN_USERNAME", "admin"),
        ADMIN_PASSWORD_HASH=os.getenv("ADMIN_PASSWORD_HASH", ""),
        RETENTION_DAYS=int(os.getenv("RETENTION_DAYS", "30")),
        RATELIMIT_STORAGE_URI=os.getenv("RATELIMIT_STORAGE_URI", "memory://"),
    )
    if test_config:
        app.config.update(test_config)
    if not app.config["SECRET_KEY"]:
        raise RuntimeError("FLASK_SECRET_KEY must be configured with a long random value.")
    if app.config["RETENTION_DAYS"] < 1:
        raise ValueError("RETENTION_DAYS must be at least 1.")

    csrf.init_app(app)
    limiter.init_app(app)

    def observed_ip():
        raw_peer_ip = request.remote_addr
        if not raw_peer_ip:
            app.logger.warning("Client IP detection rejected: request has no peer address.")
            return None
        try:
            peer_address = ipaddress.ip_address(raw_peer_ip.strip())
        except ValueError:
            app.logger.warning("Client IP detection rejected: request peer address is invalid.")
            return None
        trusted_cloudflare_peer = any(
            peer_address in network for network in _TRUSTED_RENDER_INGRESS_NETWORKS
        )
        trusted_render_local_proxy = app.config["RENDER_ENVIRONMENT"] and peer_address.is_loopback
        if not trusted_cloudflare_peer and not trusted_render_local_proxy:
            app.logger.warning("Client IP detection rejected: request did not arrive through trusted ingress.")
            return None

        raw_client_ip = request.headers.get("CF-Connecting-IP", "").strip()
        if not raw_client_ip:
            app.logger.warning("Client IP detection rejected: trusted ingress omitted CF-Connecting-IP.")
            return None
        try:
            client_address = ipaddress.ip_address(raw_client_ip)
        except ValueError:
            app.logger.warning("Client IP detection rejected: CF-Connecting-IP is invalid.")
            return None
        if not client_address.is_global:
            app.logger.warning("Client IP detection rejected: CF-Connecting-IP is not globally routable.")
            return None
        return str(client_address)

    def database():
        return get_firestore_client(app.config["FIRESTORE_PROJECT_ID"])

    def admin_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("is_admin"):
                return redirect(url_for("login", next=request.path))
            return view(*args, **kwargs)

        return wrapped

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' https://unpkg.com https://fonts.googleapis.com; "
            "style-src-attr 'unsafe-inline'; font-src 'self'; script-src 'self' https://unpkg.com; "
            "img-src 'self' data: https://unpkg.com https://*.tile.openstreetmap.org; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        )
        return response

    @app.get("/")
    def index():
        ip = observed_ip()
        return render_template("index.html", public_ip=ip)

    @app.post("/lookup")
    @limiter.limit("10 per hour")
    def lookup():
        if request.form.get("consent") != "yes":
            abort(400, description="Explicit consent is required before lookup.")
        ip = observed_ip()
        if not ip:
            flash("Your public IP could not be validated. Please reload and try again.", "error")
            return redirect(url_for("index"))
        try:
            geo = lookup_ip(ip)
            now = datetime.now(timezone.utc)
            record = {
                "public_ip": ip,
                "ip_version": "IPv4" if ipaddress.ip_address(ip).version == 4 else "IPv6",
                "country": geo.get("country", "Unknown"),
                "country_code": geo.get("country_code", ""),
                "region": geo.get("region", "Unknown"),
                "city": geo.get("city", "Unknown"),
                "isp": geo.get("isp", "Unknown"),
                "organization": geo.get("organization", "Unknown"),
                "asn": geo.get("asn", "Unknown"),
                "latitude": geo.get("latitude"),
                "longitude": geo.get("longitude"),
                "timezone": geo.get("timezone", "Unknown"),
                "accuracy": geo.get("accuracy", "Approximate IP-derived estimate"),
                "consent": True,
                "timestamp": now,
                "expires_at": now + timedelta(days=app.config["RETENTION_DAYS"]),
            }
            database().collection("visitor_logs").add(record)
            return render_template("result.html", record=record)
        except (requests.RequestException, ValueError, GoogleAPIError, GoogleAuthError) as exc:
            app.logger.exception("Consented IP lookup or Firestore write failed")
            flash(f"Lookup could not be completed ({type(exc).__name__}). Please try again later.", "error")
            return redirect(url_for("index"))

    @app.route("/admin/login", methods=["GET", "POST"])
    @limiter.limit("5 per 15 minutes", methods=["POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            password_hash = app.config["ADMIN_PASSWORD_HASH"]
            if not password_hash:
                flash("Administrator authentication is not configured.", "error")
            else:
                from werkzeug.security import check_password_hash

                if hmac.compare_digest(username, app.config["ADMIN_USERNAME"]) and check_password_hash(
                    password_hash, password
                ):
                    session.clear()
                    session["is_admin"] = True
                    return redirect(url_for("dashboard"))
                flash("Invalid administrator credentials.", "error")
        return render_template("login.html")

    @app.post("/admin/logout")
    @admin_required
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/admin")
    @admin_required
    def dashboard():
        try:
            docs = list(database().collection("visitor_logs").stream())
            records = []
            for doc in docs:
                item = doc.to_dict()
                item["id"] = doc.id
                records.append(item)
            records.sort(key=lambda item: item.get("timestamp") or datetime.min.replace(tzinfo=timezone.utc), reverse=True)

            query = request.args.get("q", "").strip().lower()
            country_filter = request.args.get("country", "").strip().lower()
            filtered = [
                item
                for item in records
                if (not query or query in " ".join(str(item.get(key, "")) for key in
                    ("public_ip", "city", "country", "region", "isp", "organization", "asn")).lower())
                and (not country_filter or country_filter == str(item.get("country", "")).lower())
            ]
            countries = {}
            cities = {}
            for item in records:
                countries[item.get("country", "Unknown")] = countries.get(item.get("country", "Unknown"), 0) + 1
                cities[item.get("city", "Unknown")] = cities.get(item.get("city", "Unknown"), 0) + 1
            map_points = [
                {
                    "lat": item.get("latitude"),
                    "lng": item.get("longitude"),
                    "city": item.get("city"),
                    "country": item.get("country"),
                    "isp": item.get("isp"),
                }
                for item in records
                if isinstance(item.get("latitude"), (int, float))
                and isinstance(item.get("longitude"), (int, float))
            ]
            return render_template(
                "dashboard.html",
                total=len(records),
                ipv4=sum(1 for item in records if item.get("ip_version") == "IPv4"),
                ipv6=sum(1 for item in records if item.get("ip_version") == "IPv6"),
                countries=sorted(countries.items(), key=lambda entry: (-entry[1], entry[0])),
                cities=sorted(cities.items(), key=lambda entry: (-entry[1], entry[0]))[:10],
                records=filtered[:200],
                map_points=map_points,
                country_filter=request.args.get("country", ""),
                query=request.args.get("q", ""),
            )
        except (GoogleAPIError, GoogleAuthError):
            app.logger.exception("Admin dashboard could not read Firestore")
            abort(503, description="Dashboard data is temporarily unavailable.")

    @app.post("/admin/delete/<record_id>")
    @admin_required
    def delete_record(record_id):
        try:
            database().collection("visitor_logs").document(record_id).delete()
        except (GoogleAPIError, GoogleAuthError):
            app.logger.exception("Could not delete visitor record %s", record_id)
            abort(503, description="Record could not be deleted.")
        flash("Record deleted.", "success")
        return redirect(url_for("dashboard"))

    @app.post("/admin/delete-all")
    @admin_required
    def delete_all():
        try:
            collection = database().collection("visitor_logs")
            batch = database().batch()
            pending = 0
            for doc in collection.stream():
                batch.delete(doc.reference)
                pending += 1
                if pending == 400:
                    batch.commit()
                    batch = database().batch()
                    pending = 0
            if pending:
                batch.commit()
        except (GoogleAPIError, GoogleAuthError):
            app.logger.exception("Could not delete all visitor records")
            abort(503, description="Records could not be deleted.")
        flash("All visitor records deleted.", "success")
        return redirect(url_for("dashboard"))

    @app.get("/privacy")
    def privacy():
        return render_template("privacy.html")

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5000")), debug=False)
