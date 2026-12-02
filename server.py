#!/usr/bin/env python3
"""Single-family internet usage dashboard and secure collector API."""

from __future__ import annotations

import datetime as dt
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import sqlite3
import threading
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
from email.message import EmailMessage


ROOT = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("FAMILY_DB_PATH", str(ROOT / "data" / "usage.sqlite3")))
HOST = os.environ.get("FAMILY_HOST", "127.0.0.1")
PORT = int(os.environ.get("FAMILY_PORT", "8080"))
ADMIN_PASSWORD = os.environ.get("FAMILY_ADMIN_PASSWORD", "")
INGEST_TOKEN = os.environ.get("FAMILY_INGEST_TOKEN", "")
BILLING_MODE = os.environ.get("FAMILY_BILLING_MODE", "disabled").lower()
COOKIE_SECURE = os.environ.get("FAMILY_COOKIE_SECURE", "").lower() in {"1", "true", "yes"}
SESSION_TTL = 12 * 60 * 60
MAX_BODY = 1_000_000
PUBLIC_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
AD_FREE_PRICE_CENTS = 100
AD_FREE_CURRENCY = "USD"
SMTP_HOST = os.environ.get("NETNEST_SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("NETNEST_SMTP_PORT", "587"))
SMTP_USER = os.environ.get("NETNEST_SMTP_USER", "")
SMTP_PASSWORD = os.environ.get("NETNEST_SMTP_PASSWORD", "")
SMTP_FROM = os.environ.get("NETNEST_SMTP_FROM", SMTP_USER)
PUBLIC_BASE_URL = os.environ.get("NETNEST_PUBLIC_BASE_URL", "").rstrip("/")
ADSENSE_CLIENT_ID = os.environ.get("NETNEST_ADSENSE_CLIENT_ID", "")
ADSENSE_SLOT_ID = os.environ.get("NETNEST_ADSENSE_SLOT_ID", "")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

sessions: dict[str, float] = {}
session_accounts: dict[str, int | None] = {}
login_attempts: dict[str, list[float]] = {}
signup_attempts: dict[str, list[float]] = {}
auth_lock = threading.Lock()


def connect_db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


def initialize_db() -> None:
    with connect_db() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'Other',
                wg_public_key TEXT UNIQUE,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS usage (
                device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                day TEXT NOT NULL,
                download_bytes INTEGER NOT NULL DEFAULT 0,
                upload_bytes INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (device_id, day)
            );
            CREATE TABLE IF NOT EXISTS wg_counters (
                public_key TEXT PRIMARY KEY,
                rx_bytes INTEGER NOT NULL,
                tx_bytes INTEGER NOT NULL,
                observed_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            INSERT OR IGNORE INTO settings (key, value) VALUES ('ad_free', 'false');
            CREATE TABLE IF NOT EXISTS accounts (
                id INTEGER PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                server_number TEXT NOT NULL UNIQUE,
                verified INTEGER NOT NULL DEFAULT 0,
                verification_token TEXT UNIQUE,
                verification_sent_at TEXT,
                created_at TEXT NOT NULL
            );
            """
        )
        columns = {row["name"] for row in db.execute("PRAGMA table_info(devices)")}
        if "account_id" not in columns:
            db.execute("ALTER TABLE devices ADD COLUMN account_id INTEGER REFERENCES accounts(id)")


def json_bytes(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def password_hash(password: str, salt: str) -> str:
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200_000)
    return base64.b64encode(digest).decode("ascii")


def valid_email(value: object) -> str:
    email = str(value or "").strip().lower()
    if len(email) > 254 or not EMAIL_RE.fullmatch(email):
        raise ValueError("Enter a valid email address")
    return email


def generate_server_number(db: sqlite3.Connection) -> str:
    for _ in range(20):
        number = "NN-" + "".join(str(secrets.randbelow(10)) for _ in range(8))
        if not db.execute("SELECT 1 FROM accounts WHERE server_number = ?", (number,)).fetchone():
            return number
    raise RuntimeError("Could not allocate a unique server number")


def smtp_configured() -> bool:
    return bool(SMTP_HOST and SMTP_FROM and SMTP_USER and SMTP_PASSWORD and PUBLIC_BASE_URL.startswith("https://"))


def send_smtp_email(to_email: str, subject: str, body: str) -> None:
    if not smtp_configured():
        raise RuntimeError("Email delivery is not configured")
    message = EmailMessage()
    message["From"] = SMTP_FROM
    message["To"] = to_email
    message["Subject"] = subject
    message.set_content(body)
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as smtp:
        smtp.ehlo()
        smtp.starttls()
        smtp.ehlo()
        if SMTP_USER:
            smtp.login(SMTP_USER, SMTP_PASSWORD)
        smtp.send_message(message)


class Handler(BaseHTTPRequestHandler):
    server_version = "NetNest/1.0"

    def log_message(self, fmt: str, *args: object) -> None:
        message = fmt % args
        if "/api/verify?" in message:
            message = re.sub(r"(/api/verify)\?[^\s\"]*", r"\1?[redacted]", message)
        print("%s - %s" % (self.address_string(), message))

    def send_json(self, status: int, value: object, headers: dict[str, str] | None = None) -> None:
        body = json_bytes(value)
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'")
        if headers:
            for name, value in headers.items():
                self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def read_json(self) -> dict:
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("Invalid content length")
        if size <= 0 or size > MAX_BODY:
            raise ValueError("Request body must be between 1 byte and 1 MB")
        try:
            value = json.loads(self.rfile.read(size))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise ValueError("Request body must be valid JSON")
        if not isinstance(value, dict):
            raise ValueError("Request body must be a JSON object")
        return value

    def request_path(self) -> str:
        return urlparse(self.path).path

    def session_id(self) -> str | None:
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except Exception:
            return None
        morsel = cookie.get("family_session")
        if not morsel:
            return None
        key = morsel.value
        with auth_lock:
            expires = sessions.get(key)
            if expires is None or expires < time.time():
                sessions.pop(key, None)
                return None
            sessions[key] = time.time() + SESSION_TTL
        return key

    def require_session(self) -> bool:
        if self.session_id():
            return True
        self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Please sign in"})
        return False

    def account_id(self) -> int | None:
        key = self.session_id()
        return session_accounts.get(key) if key else None

    def do_GET(self) -> None:
        path = self.request_path()
        if path == "/":
            self.serve_static("index.html", "text/html; charset=utf-8")
            return
        if path in {
            "/app.js",
            "/style.css",
            "/robots.txt",
            "/sitemap.xml",
            "/google48a4f563e8dadc29.html",
        }:
            content_types = {
                "/app.js": "text/javascript; charset=utf-8",
                "/style.css": "text/css; charset=utf-8",
                "/robots.txt": "text/plain; charset=utf-8",
                "/sitemap.xml": "application/xml; charset=utf-8",
                "/google48a4f563e8dadc29.html": "text/html; charset=utf-8",
            }
            content_type = content_types[path]
            self.serve_static(path[1:], content_type)
            return
        if path == "/api/session":
            self.send_json(200, {"authenticated": bool(self.session_id())})
            return
        if path == "/api/ads/config":
            configured = bool(
                re.fullmatch(r"ca-pub-\d+", ADSENSE_CLIENT_ID)
                and re.fullmatch(r"\d+", ADSENSE_SLOT_ID)
            )
            self.send_json(
                200,
                {
                    "provider": "adsense" if configured else None,
                    "configured": configured,
                    "client_id": ADSENSE_CLIENT_ID if configured else None,
                    "slot_id": ADSENSE_SLOT_ID if configured else None,
                },
            )
            return
        if path == "/api/account":
            if not self.require_session():
                return
            account_id = self.account_id()
            if account_id is None:
                self.send_json(200, {"email": None, "server_number": None, "verified": False})
                return
            with connect_db() as db:
                row = db.execute(
                    "SELECT email, server_number, verified FROM accounts WHERE id = ? AND verified = 1",
                    (account_id,),
                ).fetchone()
            if row:
                self.send_json(200, {"email": row["email"], "server_number": row["server_number"], "verified": bool(row["verified"])})
            else:
                self.send_json(200, {"email": None, "server_number": None, "verified": False})
            return
        if path == "/api/verify":
            token = urlparse(self.path).query
            from urllib.parse import parse_qs
            token = parse_qs(token).get("token", [""])[0]
            self.verify_account(token)
            return
        if path == "/api/dashboard":
            if not self.require_session():
                return
            self.dashboard()
            return
        if path == "/api/plan":
            if not self.require_session():
                return
            account_id = self.account_id()
            setting_key = f"ad_free:{account_id}" if account_id is not None else "ad_free"
            with connect_db() as db:
                row = db.execute("SELECT value FROM settings WHERE key = ?", (setting_key,)).fetchone()
            self.send_json(
                200,
                {
                    "ad_free": bool(row and row["value"] == "true"),
                    "billing_mode": BILLING_MODE,
                    "price_cents": AD_FREE_PRICE_CENTS,
                    "currency": AD_FREE_CURRENCY,
                },
            )
            return
        if path == "/api/devices":
            if not self.require_session():
                return
            self.devices()
            return
        self.send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        path = self.request_path()
        if path == "/api/login":
            self.login()
            return
        if path == "/api/logout":
            key = self.session_id()
            if key:
                with auth_lock:
                    sessions.pop(key, None)
                    session_accounts.pop(key, None)
            self.send_json(200, {"ok": True}, {"Set-Cookie": self.cookie_header("", 0)})
            return
        if path == "/api/signup":
            self.signup()
            return
        if path == "/api/verify":
            try:
                data = self.read_json()
            except ValueError as exc:
                self.send_json(400, {"error": str(exc)})
                return
            self.verify_account(str(data.get("token", "")))
            return
        if path == "/api/collect/wireguard":
            self.collect_wireguard()
            return
        if not self.require_session():
            return
        if path == "/api/billing/checkout":
            self.checkout()
        elif path == "/api/devices":
            self.create_device()
        elif path == "/api/usage":
            self.add_usage()
        else:
            self.send_json(404, {"error": "Not found"})

    def do_PATCH(self) -> None:
        if not self.require_session():
            return
        match = re.fullmatch(r"/api/devices/(\d+)", self.request_path())
        if not match:
            self.send_json(404, {"error": "Not found"})
            return
        self.update_device(int(match.group(1)))

    def do_DELETE(self) -> None:
        if not self.require_session():
            return
        match = re.fullmatch(r"/api/devices/(\d+)", self.request_path())
        if not match:
            self.send_json(404, {"error": "Not found"})
            return
        account_id = self.account_id()
        with connect_db() as db:
            cur = db.execute(
                "DELETE FROM devices WHERE id = ? AND (? IS NULL OR account_id = ?)",
                (int(match.group(1)), account_id, account_id),
            )
        if cur.rowcount == 0:
            self.send_json(404, {"error": "Device not found"})
        else:
            self.send_json(200, {"ok": True})

    def cookie_header(self, value: str, max_age: int) -> str:
        secure = "; Secure" if COOKIE_SECURE else ""
        return f"family_session={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}"

    def login(self) -> None:
        try:
            data = self.read_json()
        except ValueError as exc:
            self.send_json(400, {"error": str(exc)})
            return
        now = time.time()
        address = self.client_address[0]
        with auth_lock:
            attempts = [stamp for stamp in login_attempts.get(address, []) if now - stamp < 300]
            login_attempts[address] = attempts
            if len(attempts) >= 5:
                self.send_json(429, {"error": "Too many sign-in attempts. Try again in a few minutes."})
                return
            password = str(data.get("password", ""))
            email = str(data.get("email", "")).strip().lower()
            account_valid = False
            account_id = None
            if email:
                try:
                    email = valid_email(email)
                    with connect_db() as db:
                        account = db.execute(
                            "SELECT id, password_salt, password_hash, verified FROM accounts WHERE email = ?",
                            (email,),
                        ).fetchone()
                    if account and account["verified"] and hmac.compare_digest(
                        password_hash(password, account["password_salt"]),
                        account["password_hash"],
                    ):
                        account_valid = True
                        account_id = account["id"]
                except (ValueError, sqlite3.Error):
                    account_valid = False
            admin_valid = not email and bool(ADMIN_PASSWORD) and hmac.compare_digest(password, ADMIN_PASSWORD)
            if not account_valid and not admin_valid:
                attempts.append(now)
                login_attempts[address] = attempts
                self.send_json(401, {"error": "Incorrect password"})
                return
            login_attempts.pop(address, None)
            key = secrets.token_urlsafe(32)
            sessions[key] = now + SESSION_TTL
            session_accounts[key] = account_id
        self.send_json(200, {"ok": True}, {"Set-Cookie": self.cookie_header(key, SESSION_TTL)})

    def signup(self) -> None:
        account_id = None
        try:
            data = self.read_json()
            email = valid_email(data.get("email"))
            password = str(data.get("password", ""))
            if not 12 <= len(password) <= 128:
                raise ValueError("Password must be between 12 and 128 characters")
            if not smtp_configured():
                self.send_json(
                    503,
                    {
                        "error": "Email delivery is not configured",
                        "code": "email_not_configured",
                    },
                )
                return
            now_epoch = time.time()
            address = self.client_address[0]
            with auth_lock:
                attempts = [stamp for stamp in signup_attempts.get(address, []) if now_epoch - stamp < 3600]
                if len(attempts) >= 5:
                    self.send_json(429, {"error": "Too many signup attempts. Try again later."})
                    return
                attempts.append(now_epoch)
                signup_attempts[address] = attempts
            now = dt.datetime.now(dt.timezone.utc).isoformat()
            salt = secrets.token_urlsafe(16)
            token = secrets.token_urlsafe(32)
            with connect_db() as db:
                if db.execute("SELECT 1 FROM accounts WHERE email = ?", (email,)).fetchone():
                    self.send_json(202, {"ok": True, "message": "If eligible, check your email for an account verification link"})
                    return
                server_number = generate_server_number(db)
                db.execute(
                    """
                    INSERT INTO accounts
                    (email, password_salt, password_hash, server_number, verified, verification_token, verification_sent_at, created_at)
                    VALUES (?, ?, ?, ?, 0, ?, ?, ?)
                    """,
                    (email, salt, password_hash(password, salt), server_number, token, now, now),
                )
                account_id = db.execute("SELECT id FROM accounts WHERE email = ?", (email,)).fetchone()["id"]
            verify_url = f"{PUBLIC_BASE_URL}/api/verify?token={token}"
            send_smtp_email(
                email,
                "Verify your NetNest account",
                "Verify your NetNest account by opening this link:\n\n"
                f"{verify_url}\n\n"
                "This link confirms email ownership. Your server number will be sent only after verification.",
            )
        except ValueError as exc:
            self.send_json(400, {"error": str(exc)})
        except sqlite3.IntegrityError:
            self.send_json(409, {"error": "An account or server number already exists"})
        except (RuntimeError, smtplib.SMTPException, TimeoutError, OSError) as exc:
            if account_id is not None:
                with connect_db() as db:
                    db.execute("DELETE FROM accounts WHERE id = ? AND verified = 0", (account_id,))
            self.send_json(502, {"error": "Account could not be created because email delivery failed"})
        else:
            self.send_json(202, {"ok": True, "message": "Check your email to verify the account"})

    def verify_account(self, token: str) -> None:
        if not token:
            self.send_json(400, {"error": "Missing verification token"})
            return
        try:
            with connect_db() as db:
                db.execute("BEGIN IMMEDIATE")
                account = db.execute(
                    """
                    SELECT id, email, server_number, verified, verification_sent_at
                    FROM accounts WHERE verification_token = ?
                    """,
                    (token,),
                ).fetchone()
                if not account:
                    self.send_json(400, {"error": "Invalid or expired verification link"})
                    return
                sent_at = dt.datetime.fromisoformat(account["verification_sent_at"])
                if dt.datetime.now(dt.timezone.utc) - sent_at > dt.timedelta(hours=24):
                    db.execute(
                        "DELETE FROM accounts WHERE id = ? AND verified = 0",
                        (account["id"],),
                    )
                    self.send_json(400, {"error": "Verification link expired. Please create your account again."})
                    return
                send_smtp_email(
                    account["email"],
                    "Your NetNest server number",
                    "Your NetNest account has been verified.\n\n"
                    f"Server number: {account['server_number']}\n\n"
                    "Keep this number for account support and server identification. "
                    "Your password and private keys are never included in email.",
                )
                db.execute(
                    "UPDATE accounts SET verified = 1, verification_token = NULL WHERE id = ?",
                    (account["id"],),
                )
        except (RuntimeError, smtplib.SMTPException, TimeoutError, OSError):
            self.send_json(502, {"error": "Could not deliver the server-number email; retry the verification link"})
        else:
            self.send_json(
                200,
                {
                    "verified": True,
                    "message": "Email verified. Your server number has been sent securely.",
                },
            )

    def serve_static(self, filename: str, content_type: str) -> None:
        path = ROOT / "static" / filename
        try:
            body = path.read_bytes()
        except OSError:
            self.send_json(404, {"error": "Application assets are missing"})
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def dashboard(self) -> None:
        from urllib.parse import parse_qs

        query = parse_qs(urlparse(self.path).query)
        try:
            days = max(1, min(90, int(query.get("days", ["30"])[0])))
        except ValueError:
            days = 30
        today = dt.date.today()
        start = (today - dt.timedelta(days=days - 1)).isoformat()
        with connect_db() as db:
            devices = db.execute(
                """
                SELECT d.id, d.name, d.category, d.wg_public_key,
                       COALESCE(SUM(u.download_bytes), 0) AS download_bytes,
                       COALESCE(SUM(u.upload_bytes), 0) AS upload_bytes
                FROM devices d LEFT JOIN usage u ON u.device_id = d.id AND u.day >= ?
                WHERE (? IS NULL OR d.account_id = ?)
                GROUP BY d.id ORDER BY (download_bytes + upload_bytes) DESC, d.name COLLATE NOCASE
                """,
                (start, self.account_id(), self.account_id()),
            ).fetchall()
            daily = db.execute(
                """
                SELECT u.day, SUM(u.download_bytes) AS download_bytes, SUM(u.upload_bytes) AS upload_bytes
                FROM usage u JOIN devices d ON d.id = u.device_id
                WHERE u.day >= ? AND (? IS NULL OR d.account_id = ?)
                GROUP BY u.day ORDER BY u.day
                """,
                (start, self.account_id(), self.account_id()),
            ).fetchall()
        total_down = sum(row["download_bytes"] for row in devices)
        total_up = sum(row["upload_bytes"] for row in devices)
        self.send_json(
            200,
            {
                "range_days": days,
                "total_download_bytes": total_down,
                "total_upload_bytes": total_up,
                "total_bytes": total_down + total_up,
                "devices": [dict(row) for row in devices],
                "daily": [dict(row) for row in daily],
            },
        )

    def devices(self) -> None:
        account_id = self.account_id()
        with connect_db() as db:
            rows = db.execute(
                """
                SELECT id, name, category, wg_public_key FROM devices
                WHERE (? IS NULL OR account_id = ?)
                ORDER BY name COLLATE NOCASE
                """,
                (account_id, account_id),
            ).fetchall()
        self.send_json(200, {"devices": [dict(row) for row in rows]})

    @staticmethod
    def valid_name(value: object) -> str:
        name = str(value or "").strip()
        if not name or len(name) > 80:
            raise ValueError("Device name must be between 1 and 80 characters")
        return name

    @staticmethod
    def valid_category(value: object) -> str:
        category = str(value or "Other").strip()
        if len(category) > 40:
            raise ValueError("Category must be 40 characters or fewer")
        return category or "Other"

    @staticmethod
    def valid_public_key(value: object) -> str | None:
        key = str(value or "").strip() or None
        if key and not PUBLIC_KEY_RE.fullmatch(key):
            raise ValueError("WireGuard public key must be a 44-character base64 key")
        return key

    def create_device(self) -> None:
        try:
            data = self.read_json()
            name = self.valid_name(data.get("name"))
            category = self.valid_category(data.get("category"))
            key = self.valid_public_key(data.get("wg_public_key"))
            account_id = self.account_id()
            with connect_db() as db:
                cur = db.execute(
                    "INSERT INTO devices (name, category, wg_public_key, created_at, account_id) VALUES (?, ?, ?, ?, ?)",
                    (name, category, key, dt.datetime.now(dt.timezone.utc).isoformat(), account_id),
                )
                device_id = cur.lastrowid
        except ValueError as exc:
            self.send_json(400, {"error": str(exc)})
        except sqlite3.IntegrityError:
            self.send_json(409, {"error": "That WireGuard public key is already assigned"})
        else:
            self.send_json(201, {"id": device_id, "name": name, "category": category, "wg_public_key": key})

    def update_device(self, device_id: int) -> None:
        try:
            data = self.read_json()
            name = self.valid_name(data.get("name"))
            category = self.valid_category(data.get("category"))
            key = self.valid_public_key(data.get("wg_public_key"))
            account_id = self.account_id()
            with connect_db() as db:
                cur = db.execute(
                    """
                    UPDATE devices SET name = ?, category = ?, wg_public_key = ?
                    WHERE id = ? AND (? IS NULL OR account_id = ?)
                    """,
                    (name, category, key, device_id, account_id, account_id),
                )
        except ValueError as exc:
            self.send_json(400, {"error": str(exc)})
        except sqlite3.IntegrityError:
            self.send_json(409, {"error": "That WireGuard public key is already assigned"})
        else:
            self.send_json(200 if cur.rowcount else 404, {"ok": True} if cur.rowcount else {"error": "Device not found"})

    @staticmethod
    def valid_bytes(value: object) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 10**15:
            raise ValueError("Traffic values must be non-negative byte counts")
        return value

    @staticmethod
    def valid_day(value: object) -> str:
        try:
            day = dt.date.fromisoformat(str(value))
        except (TypeError, ValueError):
            raise ValueError("Date must use YYYY-MM-DD format")
        if day > dt.date.today():
            raise ValueError("Usage date cannot be in the future")
        return day.isoformat()

    def add_usage(self) -> None:
        try:
            data = self.read_json()
            device_id = int(data.get("device_id"))
            account_id = self.account_id()
            day = self.valid_day(data.get("day"))
            download = self.valid_bytes(data.get("download_bytes", 0))
            upload = self.valid_bytes(data.get("upload_bytes", 0))
            with connect_db() as db:
                if not db.execute(
                    "SELECT 1 FROM devices WHERE id = ? AND (? IS NULL OR account_id = ?)",
                    (device_id, account_id, account_id),
                ).fetchone():
                    self.send_json(404, {"error": "Device not found"})
                    return
                db.execute(
                    """
                    INSERT INTO usage (device_id, day, download_bytes, upload_bytes) VALUES (?, ?, ?, ?)
                    ON CONFLICT(device_id, day) DO UPDATE SET
                        download_bytes = download_bytes + excluded.download_bytes,
                        upload_bytes = upload_bytes + excluded.upload_bytes
                    """,
                    (device_id, day, download, upload),
                )
        except (ValueError, TypeError) as exc:
            self.send_json(400, {"error": str(exc) or "Invalid device ID"})
        else:
            self.send_json(201, {"ok": True})

    def checkout(self) -> None:
        if BILLING_MODE != "mock":
            self.send_json(
                503,
                {
                    "error": "Ad-free checkout is not configured. No payment was taken; this server remains on the ad-supported plan.",
                    "code": "billing_not_configured",
                },
            )
            return
        try:
            account_id = self.account_id()
            setting_key = f"ad_free:{account_id}" if account_id is not None else "ad_free"
            with connect_db() as db:
                db.execute(
                    "INSERT INTO settings (key, value) VALUES (?, 'true') "
                    "ON CONFLICT(key) DO UPDATE SET value = 'true'",
                    (setting_key,),
                )
        except sqlite3.Error:
            self.send_json(500, {"error": "Could not update the plan"})
        else:
            self.send_json(
                200,
                {
                    "ad_free": True,
                    "mode": "mock",
                    "price_cents": AD_FREE_PRICE_CENTS,
                    "currency": AD_FREE_CURRENCY,
                    "message": "Demo purchase only. No payment was processed.",
                },
            )

    def collect_wireguard(self) -> None:
        auth = self.headers.get("Authorization", "")
        supplied = auth[7:] if auth.startswith("Bearer ") else ""
        if not INGEST_TOKEN or not hmac.compare_digest(supplied, INGEST_TOKEN):
            self.send_json(401, {"error": "Invalid collector token"})
            return
        try:
            data = self.read_json()
            peers = data.get("peers")
            if not isinstance(peers, list) or len(peers) > 500:
                raise ValueError("peers must be a list with no more than 500 entries")
            observed = dt.datetime.now(dt.timezone.utc)
            day = observed.date().isoformat()
            applied = 0
            unknown = 0
            with connect_db() as db:
                for peer in peers:
                    if not isinstance(peer, dict):
                        raise ValueError("Each peer must be a JSON object")
                    key = self.valid_public_key(peer.get("public_key"))
                    if not key:
                        raise ValueError("Every peer needs a public key")
                    rx = self.valid_bytes(peer.get("rx_bytes"))
                    tx = self.valid_bytes(peer.get("tx_bytes"))
                    device = db.execute("SELECT id FROM devices WHERE wg_public_key = ?", (key,)).fetchone()
                    if not device:
                        unknown += 1
                        continue
                    previous = db.execute("SELECT rx_bytes, tx_bytes FROM wg_counters WHERE public_key = ?", (key,)).fetchone()
                    upload = rx if previous is None or rx >= previous["rx_bytes"] else rx
                    download = tx if previous is None or tx >= previous["tx_bytes"] else tx
                    if previous is not None:
                        upload = max(0, rx - previous["rx_bytes"]) if rx >= previous["rx_bytes"] else rx
                        download = max(0, tx - previous["tx_bytes"]) if tx >= previous["tx_bytes"] else tx
                    db.execute(
                        """
                        INSERT INTO usage (device_id, day, download_bytes, upload_bytes) VALUES (?, ?, ?, ?)
                        ON CONFLICT(device_id, day) DO UPDATE SET
                            download_bytes = download_bytes + excluded.download_bytes,
                            upload_bytes = upload_bytes + excluded.upload_bytes
                        """,
                        (device["id"], day, download, upload),
                    )
                    db.execute(
                        """
                        INSERT INTO wg_counters (public_key, rx_bytes, tx_bytes, observed_at) VALUES (?, ?, ?, ?)
                        ON CONFLICT(public_key) DO UPDATE SET rx_bytes = excluded.rx_bytes,
                            tx_bytes = excluded.tx_bytes, observed_at = excluded.observed_at
                        """,
                        (key, rx, tx, observed.isoformat()),
                    )
                    applied += 1
        except (ValueError, TypeError) as exc:
            self.send_json(400, {"error": str(exc) or "Invalid collector payload"})
        else:
            self.send_json(200, {"applied_peers": applied, "unknown_peers": unknown})


def main() -> None:
    if len(ADMIN_PASSWORD) < 12:
        raise SystemExit("Set FAMILY_ADMIN_PASSWORD to a unique password of at least 12 characters.")
    if INGEST_TOKEN and len(INGEST_TOKEN) < 32:
        raise SystemExit("FAMILY_INGEST_TOKEN must be at least 32 characters when configured.")
    if BILLING_MODE not in {"disabled", "mock"}:
        raise SystemExit("FAMILY_BILLING_MODE must be 'disabled' or 'mock'.")
    initialize_db()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"NetNest family bandwidth dashboard listening on {HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
