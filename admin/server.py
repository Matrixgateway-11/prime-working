#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Prime Working — admin & analytics server.  Zero dependencies, Python 3.9+ stdlib only.

Serves the static site (index.html, main.js, styles.css, assets/**, admin/**)
and a JSON API:

  public : POST /api/view  (page-view beacon from the site)
           POST /api/inquiry (registration-form capture)
           POST /api/login   (admin sign-in)
  admin  : everything else under /api needs a bearer token
           (X-Admin-Token header, or Authorization: Bearer ...)

Run:
    cd prime-working
    python3 admin/server.py            # http://127.0.0.1:8642  (site), /admin/ (panel)
    PORT=9000 HOST=127.0.0.1 python3 admin/server.py
    TRUST_PROXY=1 python3 admin/server.py   # demo mode: first X-Forwarded-For is used
                                            # when the direct peer is loopback, so you
                                            # can visualize traffic from arbitrary IPs.
                                            # Real deployments should leave it unset.

First start prints a temporary admin password ONCE. Change it in
Settings -> "Change password".

Security notes (deliberate, demo-grade):
  * binds to 127.0.0.1 — no TLS; put a TLS proxy in front for LAN/remote use
  * passwords: PBKDF2-HMAC-SHA256, 240k iterations (scrypt is unavailable on
    this machine's Python 3.9.6)
  * sessions: random 64-hex bearer tokens, stored only as SHA-256 digests, 24h
  * no cookies anywhere -> no CSRF vector
  * the SQLite DB (admin/data/prime.sqlite, 0600) holds PII (inquiries);
    keep it out of any backup or zip you share
"""

import contextlib
import csv
import hashlib
import hmac
import io
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

BASE = os.path.dirname(os.path.abspath(__file__))          # .../prime-working/admin
ROOT = os.path.dirname(BASE)                                # .../prime-working
DATA_DIR = os.path.join(BASE, "data")
DB_PATH = os.path.join(DATA_DIR, "prime.sqlite")

HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8642"))
TRUST_PROXY = os.environ.get("TRUST_PROXY", "0") == "1"

PBKDF2_ITER = 240_000
SESSION_TTL = 86_400          # 24 h
BODY_CAP_DEFAULT = 65_536

CAPS = {
    "name": 120, "phone": 32, "email": 128, "product": 64, "duration": 16,
    "company": 128, "message": 2000, "ua": 255, "referrer": 512,
    "path": 255, "detail": 512, "note": 200,
}

SEV_RANK = {"info": 0, "low": 1, "med": 2, "high": 3, "crit": 4}
STATUSES = ("new", "contacted", "converted", "rejected")
LOGIN_FAIL_WINDOW = 300      # 5 min
LOGIN_FAIL_MAX = 5
INQ_WINDOW = 300             # 5 min
INQ_MAX = 5
RATE_HIGH = 150              # req/min -> high
SCAN_WINDOW = 60             # s
SCAN_DISTINCT = 10           # distinct 404 paths in 60 s -> path_scan (med)
AUTOBLOCK_WINDOW = 300       # s
AUTOBLOCK_HIGH = 3          # high/crit events in window -> block
KEEP = {"views": 90 * 86400, "events": 14 * 86400, "logins": 30 * 86400,
        "attempts": 3600}

SUSPICIOUS_PATHS = {
    "/.env", "/.env.backup", "/.git", "/.git/config", "/wp-admin", "/wp-login.php",
    "/wp-json", "/xmlrpc.php", "/phpmyadmin", "/server-status", "/server-info",
    "/config.php", "/backup.zip", "/db.sql", "/backup", "/admin.php", "/.DS_Store",
    "/web.config", "/shell.php", "/cgi-bin",
}
SUSP_RE = re.compile(r"%2e%2e|/\.\.|%00|\.\.[/\\]", re.I)
MALICIOUS_UA_RE = re.compile(
    r"sqlmap|nikto|\bnmap\b|masscan|gobuster|dirbuster|\bdirb\b|wfuzz|acunetix|"
    r"nessus|metasploit|zmeu|censys|qualys|hydra|wpscan|joomscan", re.I)
BOT_UA_RE = re.compile(
    r"\bcurl\b|libwww|python-requests|go-http-client|okhttp|httpclient|axios|"
    r"python-urllib", re.I)
PHONE_RE = re.compile(r"^[0-9+() -]{7,16}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
STRONG_PW_RE = re.compile(r"^(?=.*[A-Za-z])(?=.*\d).{10,}$")

MIME = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp",
    ".png": "image/png", ".ico": "image/x-icon",
    ".json": "application/json; charset=utf-8",
    ".txt": "text/plain; charset=utf-8", ".woff2": "font/woff2",
}

# ---------------------------------------------------------------- data layer

_WRITE = threading.Lock()


@contextlib.contextmanager
def db(write=False):
    c = sqlite3.connect(DB_PATH, timeout=5.0)
    c.isolation_level = None            # autocommit; we manage transactions
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA busy_timeout=5000")
    try:
        if write:
            with _WRITE:
                c.execute("BEGIN IMMEDIATE")
                yield c
                c.execute("COMMIT")
        else:
            yield c
    except Exception:
        try:
            c.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        c.close()


def q(sql, args=()):
    with db() as c:
        return c.execute(sql, args).fetchall()


def q1(sql, args=()):
    with db() as c:
        return c.execute(sql, args).fetchone()


def ins(sql, args=()):
    with db(True) as c:
        cur = c.execute(sql, args)
        return cur.lastrowid


def upd(sql, args=()):
    with db(True) as c:
        c.execute(sql, args)


SCHEMA = """
CREATE TABLE IF NOT EXISTS admins(
  id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, pass_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  id INTEGER PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, ip TEXT,
  created_at INTEGER, expires_at INTEGER, last_seen INTEGER);
CREATE TABLE IF NOT EXISTS login_attempts(ts INTEGER, ip TEXT, ok INTEGER);
CREATE TABLE IF NOT EXISTS logins(
  id INTEGER PRIMARY KEY, ts INTEGER, ip TEXT, ok INTEGER, ua TEXT);
CREATE TABLE IF NOT EXISTS views(
  id INTEGER PRIMARY KEY, ts INTEGER, ip TEXT, path TEXT, ua TEXT, referrer TEXT);
CREATE TABLE IF NOT EXISTS view_daily(
  date TEXT PRIMARY KEY, views INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS inquiries(
  id INTEGER PRIMARY KEY, ts INTEGER, ip TEXT, name TEXT, phone TEXT, email TEXT,
  product TEXT, duration TEXT, company TEXT, message TEXT, ua TEXT, referrer TEXT,
  status TEXT NOT NULL DEFAULT 'new'
    CHECK(status IN ('new','contacted','converted','rejected')), status_ts INTEGER);
CREATE TABLE IF NOT EXISTS security_events(
  id INTEGER PRIMARY KEY, ts INTEGER, ip TEXT, type TEXT, severity TEXT,
  detail TEXT, path TEXT);
CREATE TABLE IF NOT EXISTS blocked_ips(
  ip TEXT PRIMARY KEY, added_at INTEGER, auto INTEGER DEFAULT 0,
  note TEXT, expires_at INTEGER);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
"""

DEFAULT_SETTINGS = {
    "auto_block": "1",
    "block_hours": "72",
    "rate_per_min": "60",
    "pending_password_change": "0",
}


def get_settings():
    rows = {r["key"]: r["value"] for r in q("SELECT key, value FROM settings")}
    return {k: rows.get(k, v) for k, v in DEFAULT_SETTINGS.items()}


def hash_password(pw):
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), bytes.fromhex(salt),
                              PBKDF2_ITER, 32).hex()
    return "pbkdf2$%d$%s$%s" % (PBKDF2_ITER, salt, dk)


def verify_password(stored, pw):
    try:
        _, iters, salt, dk = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"),
                                    bytes.fromhex(salt), int(iters), 32).hex()
        return hmac.compare_digest(calc, dk)
    except (ValueError, IndexError):
        return False


def clean(s, limit=512):
    """Cap length + strip CR/LF/tabs so stored text can't inject log rows."""
    if s is None:
        return ""
    s = re.sub(r"[\r\n\t]+", " ", str(s))
    return s[:limit]


def now_iso(ts):
    import time as _t
    return _t.strftime("%Y-%m-%dT%H:%M:%SZ", _t.gmtime(ts))


# in-memory state -------------------------------------------------------------

SEC_LOCK = threading.Lock()
BLOCK_SET = set()
_req = {}        # ip -> deque of ts (last 60 s), unauthenticated requests
_scan = {}       # ip -> deque of (ts, path) for 404 scanning
_throttle = {}   # (ip, key) -> last-fire ts (event dedupe)


def throttle(ip, key, window):
    """Fire at most once per window. Returns True when the caller should fire."""
    now = int(time.time())
    with SEC_LOCK:
        last = _throttle.get((ip, key), 0)
        if now - last >= window:
            _throttle[(ip, key)] = now
            if len(_throttle) > 20000:
                for k in [k for k, ts in _throttle.items() if now - ts > 1200]:
                    del _throttle[k]
            return True
        return False


# ---------------------------------------------------------------- security

def log_event(ip, etype, severity, detail, path=""):
    ts = int(time.time())
    with db(True) as c:
        c.execute(
            "INSERT INTO security_events(ts, ip, type, severity, detail, path) "
            "VALUES(?,?,?,?,?,?)",
            (ts, clean(ip, 64), etype, severity, clean(detail, CAPS["detail"]),
             clean(path, CAPS["path"])))
    if severity in ("high", "crit"):
        maybe_autoblock(ip, severity, ts)


def maybe_autoblock(ip, severity, ts):
    s = get_settings()
    if s["auto_block"] != "1":
        return
    if ip in ("127.0.0.1", "::1"):
        return  # never auto-lock the machine the admin is running the panel on
    if ip in BLOCK_SET:
        return
    cnt = q1("SELECT COUNT(*) AS n FROM security_events "
             "WHERE ip=? AND ts>? AND severity IN ('high','crit')",
             (ip, ts - AUTOBLOCK_WINDOW))["n"]
    if severity == "crit" or cnt >= AUTOBLOCK_HIGH:
        hours = int(s["block_hours"])
        exp = (ts + hours * 3600) if hours else None
        note = ("auto-block: %d high+ event%s in last 5 min"
                % (cnt, "" if cnt == 1 else "s"))
        with db(True) as c:
            c.execute("INSERT OR IGNORE INTO blocked_ips"
                      "(ip, added_at, auto, note, expires_at) VALUES(?,?,?,?,?)",
                      (clean(ip, 64), ts, 1, clean(note, CAPS["note"]), exp))
        refresh_blockset(force=True)


def refresh_blockset(force=False):
    global BLOCK_SET
    now = int(time.time())
    if not force:
        with SEC_LOCK:
            if now - getattr(refresh_blockset, "_last", 0) < 30:
                return
    with db(True) as c:
        c.execute("DELETE FROM blocked_ips WHERE expires_at IS NOT NULL "
                  "AND expires_at < ?", (now,))
    rows = q("SELECT ip FROM blocked_ips WHERE expires_at IS NULL "
             "OR expires_at > ?", (now,))
    with SEC_LOCK:
        refresh_blockset._last = now
        BLOCK_SET = {r["ip"] for r in rows}


def suspicious_path(raw, decoded):
    if decoded in SUSPICIOUS_PATHS:
        return True
    return bool(SUSP_RE.search(raw) or SUSP_RE.search(decoded))


# ---------------------------------------------------------------- bootstrap

def bootstrap():
    os.makedirs(DATA_DIR, exist_ok=True)
    try:
        os.chmod(DATA_DIR, 0o700)
    except OSError:
        pass
    conn = sqlite3.connect(DB_PATH, timeout=5.0)
    conn.isolation_level = None
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    for stmt in SCHEMA.strip().split(";"):
        if stmt.strip():
            conn.execute(stmt)
    for k, v in DEFAULT_SETTINGS.items():
        conn.execute("INSERT OR IGNORE INTO settings(key, value) VALUES(?,?)", (k, v))
    row = conn.execute("SELECT COUNT(*) AS n FROM admins").fetchone()
    if row["n"] == 0:
        pw = os.environ.get("ADMIN_PASSWORD", "")
        generated = False
        if not pw:
            pw = secrets.token_urlsafe(12)
            generated = True
        ts = int(time.time())
        conn.execute("INSERT INTO admins(username, pass_hash, created_at, updated_at) "
                     "VALUES('admin', ?, ?, ?)", (hash_password(pw), ts, ts))
        conn.execute("INSERT OR REPLACE INTO settings(key, value) VALUES(?,?)",
                     ("pending_password_change", "1" if generated else "0"))
        conn.commit()
        if generated:
            print("=" * 60)
            print("Prime Working admin — TEMPORARY admin password (shown once):")
            print("    %s" % pw)
            print("Sign in at http://%s:%d/admin/ and change it in Settings."
                  % (HOST, PORT))
            print("=" * 60)
    conn.execute("DELETE FROM sessions WHERE expires_at < ?", (int(time.time()),))
    conn.commit()
    conn.close()
    try:
        os.chmod(DB_PATH, 0o600)
    except OSError:
        pass
    _prune_rows()
    refresh_blockset(force=True)


def _prune_rows():
    now = int(time.time())
    with db(True) as c:
        c.execute("DELETE FROM views WHERE ts < ?", (now - KEEP["views"],))
        c.execute("DELETE FROM security_events WHERE ts < ?", (now - KEEP["events"],))
        c.execute("DELETE FROM logins WHERE ts < ?", (now - KEEP["logins"],))
        c.execute("DELETE FROM login_attempts WHERE ts < ?", (now - KEEP["attempts"],))
        c.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
        c.execute("DELETE FROM login_attempts WHERE ts < ?", (now - 3600,))


def _background():
    last_prune = time.time()
    while True:
        try:
            refresh_blockset()
            if time.time() - last_prune > 3600:
                _prune_rows()
                last_prune = time.time()
        except Exception:
            pass
        time.sleep(30)


def wipe_analytics():
    """Clear analytics history: page views, security events and the admin
    login log. Inquiries, settings and the blocklist are kept."""
    now = int(time.time())
    counts = {
        "views": q1("SELECT COUNT(*) AS n FROM views")["n"],
        "events": q1("SELECT COUNT(*) AS n FROM security_events")["n"],
        "logins": q1("SELECT COUNT(*) AS n FROM logins")["n"],
    }
    with db(True) as c:
        c.execute("DELETE FROM views")
        c.execute("DELETE FROM view_daily")
        c.execute("DELETE FROM security_events")
        c.execute("DELETE FROM logins")
        c.execute("DELETE FROM login_attempts")
        c.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
    return dict(counts, ok=True)


# ---------------------------------------------------------------- HTTP

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "PrimeWorking/1.0"

    # --- plumbing -----------------------------------------------------------

    def log_message(self, *a):
        pass

    def do_GET(self):
        self._dispatch()

    def do_POST(self):
        self._dispatch()

    def do_PUT(self):
        self._dispatch()

    def do_DELETE(self):
        self._dispatch()

    def do_HEAD(self):
        self._dispatch()

    def do_OPTIONS(self):
        self._dispatch()

    def _client_ip(self):
        peer = self.client_address[0]
        if TRUST_PROXY and peer in ("127.0.0.1", "::1"):
            v = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
            try:
                ipaddress.ip_address(v)
                return v
            except ValueError:
                pass
        return peer

    def _respond(self, status, body, ctype, extra=None, head_only=False):
        try:
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Type", ctype)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Vary", "Origin")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if not head_only:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, status, obj, extra=None):
        body = json.dumps(obj).encode("utf-8")
        self._respond(status, body, "application/json; charset=utf-8", extra)

    def _body(self, cap=BODY_CAP_DEFAULT):
        n = int(self.headers.get("Content-Length") or 0)
        if n > cap:
            return None, n
        data = self.rfile.read(n) if n else b""
        return data, n

    def _safe_500(self, e):
        try:
            self._json(500, {"error": "internal error"})
        except Exception:
            pass

    # --- routing ------------------------------------------------------------

    def _dispatch(self):
        try:
            self._route()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            self._safe_500(e)

    def _route(self):
        parsed = urlparse(self.path)
        raw = parsed.path
        try:
            path = unquote(raw)
        except Exception:
            path = raw
        ip = self._client_ip()
        self._ip = ip
        method = self.command
        is_api = raw.startswith("/api/")

        # 1) blocklist — before anything else
        if ip in BLOCK_SET:
            if throttle(ip, "blocked_hit", 300):
                log_event(ip, "blocked_hit", "info",
                          "blocked request to %s" % clean(raw, 120), raw)
            extra = {"Retry-After": "900"}
            if is_api:
                self._json(403, {"error": "blocked"}, extra)
            else:
                self._respond(403, _PAGE_BLOCKED, "text/html; charset=utf-8", extra)
            return

        ua = clean(self.headers.get("User-Agent") or "", 255)

        # 2) threat heuristics (unauthenticated traffic only)
        authed = False
        if is_api and method in ("GET", "POST", "PUT", "DELETE") \
                and not raw in ("/api/login", "/api/inquiry", "/api/view"):
            authed = self._authed(ip)
        if not authed:
            self._scan_threats(ip, raw, path, ua, method, is_api)

        # 3) dispatch
        if is_api:
            self._route_api(method, raw, parsed, ip, authed)
        else:
            self._serve_static(raw, path, method)

    def _scan_threats(self, ip, raw, path, ua, method, is_api):
        now = int(time.time())

        # malicious / scripted user agents
        if MALICIOUS_UA_RE.search(ua):
            if throttle(ip, "ua_mal", 300):
                log_event(ip, "malicious_ua", "high",
                          "scanner user agent: %s" % clean(ua, 80), raw)
        elif BOT_UA_RE.search(ua):
            if throttle(ip, "ua_bot", 300):
                log_event(ip, "bot_ua", "low",
                          "scripted user agent: %s" % clean(ua, 80), raw)

        # suspicious paths (probe of /.env, /wp-admin, traversal, ...)
        if suspicious_path(raw, path) or path in SUSPICIOUS_PATHS:
            if throttle(ip, "susp_%s" % path, 120):
                log_event(ip, "suspicious_path", "high",
                          "probe of %s" % clean(path, 120), raw)
            else:
                log_event(ip, "suspicious_path", "info",
                          "repeat probe of %s" % clean(path, 120), raw)

        # per-IP rate abuse
        dq = _req.setdefault(ip, deque(maxlen=400))
        dq.append(now)
        while dq and now - dq[0] > 60:
            dq.popleft()
        recent = len(dq)
        rate_med = int(get_settings()["rate_per_min"])
        if recent >= RATE_HIGH:
            if throttle(ip, "rate_h", 300):
                log_event(ip, "rate_abuse", "high",
                          "%d requests in 60s" % recent, raw)
        elif recent >= rate_med:
            if throttle(ip, "rate_m", 300):
                log_event(ip, "rate_abuse", "med",
                          "%d requests in 60s" % recent, raw)

    def _authed(self, ip):
        token = self.headers.get("X-Admin-Token") or ""
        if not token:
            auth = self.headers.get("Authorization") or ""
            if auth.lower().startswith("bearer "):
                token = auth[7:].strip()
        if not token:
            return False
        h = hashlib.sha256(token.encode("utf-8")).hexdigest()
        row = q1("SELECT * FROM sessions WHERE token_hash=?", (h,))
        if not row or row["expires_at"] <= int(time.time()):
            return False
        if row["last_seen"] < int(time.time()) - 60:
            upd("UPDATE sessions SET last_seen=? WHERE id=?",
                (int(time.time()), row["id"]))
        return True

    # --- static --------------------------------------------------------------

    def resolve_static(self, key):
        key = key.strip("/")
        if key in ("", "index.html"):
            return "index.html"
        if key in ("main.js", "styles.css"):
            return key
        if key == "admin":
            return "admin/admin.html"
        if key in ("admin/admin.html", "admin/admin.js", "admin/admin.css"):
            return key
        if key.startswith("assets/"):
            parts = [p for p in key.split("/") if p not in ("", ".")]
            if any(p == ".." for p in parts) or len(parts) > 5 or len(key) > 300:
                return None
            return "/".join(parts)
        return None

    def _serve_static(self, raw, path, method):
        if method not in ("GET", "HEAD"):
            self._respond(405, b"", "text/plain", {"Allow": "GET, HEAD"},
                          head_only=(method == "HEAD"))
            return
        target = self.resolve_static(path.strip("/") if path != "/" else "")
        fpath = None
        if target:
            fpath = os.path.realpath(os.path.join(ROOT, target))
            if not (fpath == ROOT or fpath.startswith(ROOT + os.sep)):
                fpath = None
        if not fpath or not os.path.isfile(fpath):
            self._on_404(raw, path, method)
            return
        with open(fpath, "rb") as f:
            data = f.read()
        ext = os.path.splitext(fpath)[1].lower()
        ctype = MIME.get(ext) or (mimetypes.guess_type(fpath)[0] or
                                  "application/octet-stream")
        extra = {"X-Content-Type-Options": "nosniff"}
        if ext in (".html", ".css", ".js"):
            extra["Cache-Control"] = "no-cache"
        self._respond(200, data, ctype, extra, head_only=(method == "HEAD"))

    def _on_404(self, raw, path, method):
        ip = self._ip
        now = int(time.time())
        # 404 path-scan tracking (distinct paths in 60 s)
        dq = _scan.setdefault(ip, deque(maxlen=200))
        dq.append((now, path))
        while dq and now - dq[0][0] > SCAN_WINDOW:
            dq.popleft()
        distinct = len({p for _, p in dq})
        if distinct >= SCAN_DISTINCT and throttle(ip, "path_scan", 300):
            log_event(ip, "path_scan", "med",
                      "%d distinct 404 paths in 60s" % distinct, raw)
        body = _PAGE_404
        self._respond(404, body, "text/html; charset=utf-8",
                      head_only=(method == "HEAD"))

    # --- API -----------------------------------------------------------------

    ROUTES = (
        ("POST", re.compile(r"^/api/inquiry$"), "api_inquiry", False),
        ("POST", re.compile(r"^/api/view$"), "api_view", False),
        ("POST", re.compile(r"^/api/login$"), "api_login", False),
        ("POST", re.compile(r"^/api/logout$"), "api_logout", True),
        ("GET", re.compile(r"^/api/me$"), "api_me", True),
        ("POST", re.compile(r"^/api/password$"), "api_password", True),
        ("GET", re.compile(r"^/api/settings$"), "api_get_settings", True),
        ("PUT", re.compile(r"^/api/settings$"), "api_put_settings", True),
        ("GET", re.compile(r"^/api/overview$"), "api_overview", True),
        ("GET", re.compile(r"^/api/views$"), "api_views", True),
        ("GET", re.compile(r"^/api/inquiries$"), "api_inquiries", True),
        ("PUT", re.compile(r"^/api/inquiries/(\d+)/status$"), "api_inquiry_status", True),
        ("DELETE", re.compile(r"^/api/inquiries/(\d+)$"), "api_inquiry_delete", True),
        ("GET", re.compile(r"^/api/events$"), "api_events", True),
        ("GET", re.compile(r"^/api/logins$"), "api_logins", True),
        ("GET", re.compile(r"^/api/blocklist$"), "api_blocklist", True),
        ("POST", re.compile(r"^/api/block$"), "api_block", True),
        ("DELETE", re.compile(r"^/api/block/([^/]+)$"), "api_unblock", True),
        ("GET", re.compile(r"^/api/export/(inquiries|views|logins|events)\.csv$"),
         "api_export", True),
        ("POST", re.compile(r"^/api/wipe$"), "api_wipe", True),
    )

    def _route_api(self, method, raw, parsed, ip, authed):
        query = parse_qs(parsed.query)
        allow = []
        for m, rx, name, needs_auth in self.ROUTES:
            match = rx.match(raw)
            if not match:
                continue
            if m == method:
                fn = getattr(self, name)
                body = b""
                if m in ("POST", "PUT"):
                    body, _n = self._body(
                        4096 if name in ("api_inquiry", "api_view") else
                        2048 if name in ("api_login", "api_password",
                                         "api_block", "api_put_settings",
                                         "api_inquiry_status") else BODY_CAP_DEFAULT)
                if not authed and needs_auth:
                    self._json(401, {"error": "unauthorized"})
                    return
                fn(match, query, body, ip, m)
                return
            allow.append(m)
        if allow:
            self._respond(405, b"", "text/plain",
                          {"Allow": ", ".join(allow)}, head_only=(method == "HEAD"))
        else:
            self._json(404, {"error": "not found"})

    # public endpoints ---------------------------------------------------------

    def api_view(self, match, query, body, ip, method):
        # accepts x-www-form-urlencoded (sendBeacon), JSON or raw key=value
        text = (body or b"").decode("utf-8", "replace")
        fields = {}
        if text:
            if text.lstrip()[:1] in ("{", "["):
                try:
                    fields = json.loads(text)
                except ValueError:
                    fields = {}
            else:
                fields = {k: v[0] for k, v in parse_qs(text).items()}
        p = clean(fields.get("path") or query.get("path", [""])[0], CAPS["path"])
        ref = clean(fields.get("referrer") or query.get("referrer", [""])[0],
                    CAPS["referrer"])
        if not p:
            p = "/"
        ua = clean(self.headers.get("User-Agent") or "", CAPS["ua"])
        ts = int(time.time())
        with db(True) as c:
            c.execute("INSERT INTO views(ts, ip, path, ua, referrer) "
                      "VALUES(?,?,?,?,?)", (ts, clean(ip, 64), p, ua, ref))
            day = time.strftime("%Y-%m-%d", time.gmtime(ts))
            c.execute("INSERT INTO view_daily(date, views) VALUES(?, 1) "
                      "ON CONFLICT(date) DO UPDATE SET views = views + 1", (day,))
        self._json(202, {"ok": True})

    def api_inquiry(self, match, query, body, ip, method):
        try:
            d = json.loads((body or b"{}").decode("utf-8", "replace"))
        except ValueError:
            self._json(400, {"error": "bad json"})
            return
        if not isinstance(d, dict):
            self._json(400, {"error": "bad payload"})
            return
        name = clean(d.get("name"), CAPS["name"]).strip()
        phone = clean(d.get("phone"), CAPS["phone"]).strip()
        email = clean(d.get("email"), CAPS["email"]).strip()
        product = clean(d.get("product"), CAPS["product"]).strip()
        duration = clean(d.get("duration"), CAPS["duration"]).strip() or "monthly"
        company = clean(d.get("company"), CAPS["company"]).strip()
        message = clean(d.get("message"), CAPS["message"]).strip()
        if not name:
            self._json(400, {"error": "name required"})
            return
        if len(name) > CAPS["name"] or not phone:
            self._json(400, {"error": "invalid field"})
            return
        if not PHONE_RE.match(phone):
            self._json(400, {"error": "invalid phone"})
            return
        if email and not EMAIL_RE.match(email):
            self._json(400, {"error": "invalid email"})
            return
        if duration not in ("monthly", "short-term", "annual"):
            duration = "monthly"
        now = int(time.time())
        cnt = q1("SELECT COUNT(*) AS n FROM inquiries WHERE ip=? AND ts>?",
                 (ip, now - INQ_WINDOW))["n"]
        if cnt >= INQ_MAX:
            self._json(429, {"error": "too many requests", "retry_after": INQ_WINDOW},
                       {"Retry-After": str(INQ_WINDOW)})
            return
        ua = clean(self.headers.get("User-Agent") or "", CAPS["ua"])
        ref = clean(self.headers.get("Referer") or "", CAPS["referrer"])
        iid = ins(
            "INSERT INTO inquiries(ts, ip, name, phone, email, product, duration,"
            " company, message, ua, referrer, status, status_ts) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,'new',?)",
            (now, clean(ip, 64), name, phone, email, product, duration,
             company, message, ua, ref, now))
        self._json(200, {"id": iid, "status": "new"})

    def api_login(self, match, query, body, ip, method):
        try:
            d = json.loads((body or b"{}").decode("utf-8", "replace"))
            pw = d.get("password") or ""
        except (ValueError, AttributeError):
            self._json(400, {"error": "bad json"})
            return
        now = int(time.time())
        fails = q1("SELECT COUNT(*) AS n FROM login_attempts "
                   "WHERE ip=? AND ok=0 AND ts>?", (ip, now - LOGIN_FAIL_WINDOW))["n"]
        if fails >= LOGIN_FAIL_MAX:
            self._json(429, {"error": "too many attempts",
                             "retry_after": LOGIN_FAIL_WINDOW},
                       {"Retry-After": str(LOGIN_FAIL_WINDOW)})
            return
        admin = q1("SELECT pass_hash FROM admins LIMIT 1")
        ok = bool(admin and verify_password(admin["pass_hash"], pw))
        ua = clean(self.headers.get("User-Agent") or "", CAPS["ua"])
        if ok:
            upd("DELETE FROM login_attempts WHERE ip=?", (ip,))
            ins("INSERT INTO logins(ts, ip, ok, ua) VALUES(?,?,1,?)",
                (now, clean(ip, 64), ua))
            token = secrets.token_hex(32)
            thash = hashlib.sha256(token.encode("utf-8")).hexdigest()
            ins("INSERT INTO sessions(token_hash, ip, created_at, expires_at, last_seen) "
                "VALUES(?,?,?,?,?)",
                (thash, clean(ip, 64), now, now + SESSION_TTL, now))
            self._json(200, {"token": token, "expires_at": now + SESSION_TTL})
            return
        # failure
        ins("INSERT INTO logins(ts, ip, ok, ua) VALUES(?,?,0,?)",
            (now, clean(ip, 64), ua))
        ins("INSERT INTO login_attempts(ts, ip, ok) VALUES(?,?,0)", (now, clean(ip, 64)))
        newf = q1("SELECT COUNT(*) AS n FROM login_attempts "
                  "WHERE ip=? AND ok=0 AND ts>?", (ip, now - LOGIN_FAIL_WINDOW))["n"]
        if newf == 10:
            log_event(ip, "brute_force", "crit",
                      "10 failed logins in 5 min", "/api/login")
        elif newf == 5:
            log_event(ip, "brute_force", "high",
                      "5 failed logins in 5 min", "/api/login")
        else:
            log_event(ip, "login_failed", "low",
                      "failed login attempt (%d in window)" % newf, "/api/login")
        self._json(401, {"error": "bad-password"})

    # admin endpoints ---------------------------------------------------------

    def api_logout(self, match, query, body, ip, method):
        token = self._token()
        if token:
            h = hashlib.sha256(token.encode("utf-8")).hexdigest()
            upd("DELETE FROM sessions WHERE token_hash=?", (h,))
        self._json(200, {"ok": True})

    def _token(self):
        token = self.headers.get("X-Admin-Token") or ""
        if not token:
            auth = self.headers.get("Authorization") or ""
            if auth.lower().startswith("bearer "):
                token = auth[7:].strip()
        return token

    def api_me(self, match, query, body, ip, method):
        row = q1("SELECT * FROM sessions WHERE token_hash=?",
                 (hashlib.sha256(self._token().encode("utf-8")).hexdigest(),))
        if not row:
            self._json(401, {"error": "unauthorized"})
            return
        self._json(200, {"expires_at": row["expires_at"], "ip": self._ip})

    def api_overview(self, match, query, body, ip, method):
        now = int(time.time())
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        v_today = q1("SELECT views AS n FROM view_daily WHERE date=?", (day,))
        v_7d = q1("SELECT COALESCE(SUM(views),0) AS n FROM view_daily "
                  "WHERE date >= date(?, '-6 days')", (day,))["n"]
        u_7d = q1("SELECT COUNT(DISTINCT ip) AS n FROM views "
                  "WHERE ts > ?", (now - 7 * 86400,))["n"]
        inq = {s: q1("SELECT COUNT(*) AS n FROM inquiries WHERE status=?",
                     (s,))["n"] for s in STATUSES}
        inq["total"] = sum(inq[s] for s in STATUSES)
        ev_15m = q1("SELECT COUNT(*) AS n FROM security_events "
                    "WHERE ts > ? AND severity IN ('med','high','crit')",
                    (now - 900,))["n"]
        last = q1("SELECT ts, type, severity, ip, detail FROM security_events "
                  "WHERE ts > ? AND severity IN ('med','high','crit') "
                  "ORDER BY id DESC LIMIT 1", (now - 900,))
        blocked = q1("SELECT COUNT(*) AS n FROM blocked_ips "
                     "WHERE expires_at IS NULL OR expires_at > ?", (now,))["n"]
        l24 = q1("SELECT SUM(ok) AS ok, SUM(1-ok) AS fail FROM logins "
                  "WHERE ts > ?", (now - 86400,))
        lo, lf = (l24["ok"] or 0), (l24["fail"] or 0)
        # 30-day series (zero-filled)
        import datetime as _dt
        dates = [(_dt.date.today() - _dt.timedelta(days=i)).isoformat()
                 for i in range(29, -1, -1)]
        rows = {r["date"]: r for r in q(
            "SELECT date(ts) AS date, COUNT(*) AS views, COUNT(DISTINCT ip) AS unique_ips"
            " FROM views WHERE ts > ? GROUP BY date(ts)",
            (now - 30 * 86400,))}
        series = []
        for d in dates:
            r = rows.get(d)
            series.append({"d": d, "views": r["views"] if r else 0,
                           "unique": r["unique_ips"] if r else 0})
        top_pages = q("SELECT path, COUNT(*) AS views FROM views WHERE ts > ? "
                      "GROUP BY path ORDER BY views DESC LIMIT 5",
                      (now - 30 * 86400,))
        recent_logins = q("SELECT ts, ip, ok, ua FROM logins ORDER BY id DESC "
                          "LIMIT 8")
        recent_inq = q("SELECT id, ts, name, phone, product, status, ip "
                       "FROM inquiries ORDER BY id DESC LIMIT 5")
        attack_live = bool(last)
        self._json(200, {
            "views_today": v_today["n"] if v_today else 0,
            "views_7d": v_7d, "unique_7d": u_7d,
            "inquiries": inq,
            "security": {
                "events_15m": ev_15m,
                "last": (dict(last) if last else None),
                "blocked": blocked,
                "live": attack_live,
            },
            "logins_24h": {"ok": lo, "fail": lf},
            "series": series,
            "top_pages": [dict(r) for r in top_pages],
            "recent_logins": [dict(r) for r in recent_logins],
            "recent_inquiries": [dict(r) for r in recent_inq],
            "settings": get_settings(),
            "my_ip": self._ip,
        })

    def api_views(self, match, query, body, ip, method):
        limit = min(int(query.get("limit", ["50"])[0] or 50), 200)
        offset = int(query.get("offset", ["0"])[0] or 0)
        total = q1("SELECT COUNT(*) AS n FROM views")["n"]
        rows = q("SELECT ts, ip, path, ua, referrer FROM views "
                 "ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset))
        self._json(200, {"rows": [dict(r) for r in rows], "total": total})

    def api_inquiries(self, match, query, body, ip, method):
        status = query.get("status", ["all"])[0]
        qq = clean(query.get("q", [""])[0], 64).strip()
        limit = min(int(query.get("limit", ["200"])[0] or 200), 500)
        where, args = ["1=1"], []
        if status in STATUSES:
            where.append("status = ?")
            args.append(status)
        if qq:
            esc = qq.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            where.append("(name LIKE ? ESCAPE '\\' OR phone LIKE ? ESCAPE '\\' "
                         "OR company LIKE ? ESCAPE '\\' OR message LIKE ? ESCAPE '\\')")
            args += [esc] * 4
        args.append(limit)
        rows = q("SELECT * FROM inquiries WHERE %s ORDER BY id DESC LIMIT ?"
                 % " AND ".join(where), args)
        counts = {s: q1("SELECT COUNT(*) AS n FROM inquiries WHERE status=?",
                        (s,))["n"] for s in STATUSES}
        self._json(200, {"rows": [dict(r) for r in rows], "counts": counts})

    def api_inquiry_status(self, match, query, body, ip, method):
        iid = int(match.group(1))
        try:
            d = json.loads((body or b"{}").decode("utf-8", "replace"))
        except ValueError:
            self._json(400, {"error": "bad json"})
            return
        status = d.get("status")
        if status not in STATUSES:
            self._json(400, {"error": "invalid status"})
            return
        now = int(time.time())
        with db(True) as c:
            cur = c.execute("UPDATE inquiries SET status=?, status_ts=? WHERE id=?",
                            (status, now, iid))
            if cur.rowcount == 0:
                self._json(404, {"error": "not found"})
                return
        self._json(200, {"id": iid, "status": status, "updated_at": now})

    def api_inquiry_delete(self, match, query, body, ip, method):
        iid = int(match.group(1))
        with db(True) as c:
            cur = c.execute("DELETE FROM inquiries WHERE id=?", (iid,))
            if cur.rowcount == 0:
                self._json(404, {"error": "not found"})
                return
        self._json(200, {"ok": True, "id": iid})

    SEV_CASE = ("CASE severity WHEN 'info' THEN 0 WHEN 'low' THEN 1 "
                "WHEN 'med' THEN 2 WHEN 'high' THEN 3 WHEN 'crit' THEN 4 END")

    def api_events(self, match, query, body, ip, method):
        limit = min(int(query.get("limit", ["200"])[0] or 200), 500)
        sev = query.get("severity", [""])[0]
        typ = clean(query.get("type", [""])[0], 64)
        where, args = ["1=1"], []
        if sev in SEV_RANK:
            where.append("(%s) >= ?" % self.SEV_CASE)
            args.append(SEV_RANK[sev])
        if typ:
            where.append("type = ?")
            args.append(typ)
        args.append(limit)
        rows = q("SELECT id, ts, ip, type, severity, detail, path FROM security_events"
                 " WHERE %s ORDER BY id DESC LIMIT ?" % " AND ".join(where), args)
        total = q1("SELECT COUNT(*) AS n FROM security_events")["n"]
        offenders = q("SELECT ip, COUNT(*) AS n FROM security_events "
                      "WHERE ts > ? GROUP BY ip ORDER BY n DESC LIMIT 5",
                      (int(time.time()) - 86400,))
        self._json(200, {"rows": [dict(r) for r in rows], "total": total,
                         "offenders": [dict(r) for r in offenders]})

    def api_logins(self, match, query, body, ip, method):
        limit = min(int(query.get("limit", ["100"])[0] or 100), 500)
        rows = q("SELECT ts, ip, ok, ua FROM logins ORDER BY id DESC LIMIT ?",
                 (limit,))
        self._json(200, {"rows": [dict(r) for r in rows],
                         "total": q1("SELECT COUNT(*) AS n FROM logins")["n"]})

    def api_blocklist(self, match, query, body, ip, method):
        rows = q("SELECT ip, added_at, auto, note, expires_at FROM blocked_ips "
                 "ORDER BY added_at DESC")
        self._json(200, {"rows": [dict(r) for r in rows]})

    def api_block(self, match, query, body, ip, method):
        try:
            d = json.loads((body or b"{}").decode("utf-8", "replace"))
        except ValueError:
            self._json(400, {"error": "bad json"})
            return
        target = clean(d.get("ip"), 64).strip()
        note = clean(d.get("note") or "manual block", CAPS["note"])
        try:
            ipaddress.ip_address(target)
        except ValueError:
            self._json(400, {"error": "invalid ip"})
            return
        if target == self._ip:
            self._json(400, {"error": "own address",
                             "detail": "you are blocking the IP you are connected from"})
            return
        if q1("SELECT 1 AS x FROM blocked_ips WHERE ip=?", (target,)):
            self._json(409, {"error": "already blocked"})
            return
        now = int(time.time())
        ins("INSERT INTO blocked_ips(ip, added_at, auto, note, expires_at) "
            "VALUES(?,?,?,?,NULL)", (target, now, 0, note))
        refresh_blockset(force=True)
        self._json(200, {"ip": target, "added_at": now})

    def api_unblock(self, match, query, body, ip, method):
        target = clean(match.group(1), 64)
        try:
            ipaddress.ip_address(target)
        except ValueError:
            self._json(400, {"error": "invalid ip"})
            return
        with db(True) as c:
            cur = c.execute("DELETE FROM blocked_ips WHERE ip=?", (target,))
            if cur.rowcount == 0:
                self._json(404, {"error": "not in blocklist"})
                return
        refresh_blockset(force=True)
        self._json(200, {"ok": True, "ip": target})

    def api_get_settings(self, match, query, body, ip, method):
        s = get_settings()
        self._json(200, s)

    def api_put_settings(self, match, query, body, ip, method):
        try:
            d = json.loads((body or b"{}").decode("utf-8", "replace"))
        except ValueError:
            self._json(400, {"error": "bad json"})
            return
        cur = get_settings()
        for k in ("auto_block", "block_hours", "rate_per_min"):
            if k in d:
                if k == "auto_block":
                    v = "1" if d[k] else "0"
                else:
                    try:
                        v = int(d[k])
                    except (TypeError, ValueError):
                        self._json(400, {"error": "bad value for " + k})
                        return
                    if k == "block_hours" and not (1 <= v <= 168):
                        self._json(400, {"error": "block_hours must be 1-168"})
                        return
                    if k == "rate_per_min" and not (5 <= v <= 500):
                        self._json(400, {"error": "rate_per_min must be 5-500"})
                        return
                upd("INSERT OR REPLACE INTO settings(key, value) VALUES(?,?)",
                    (k, str(v)))
        self._json(200, get_settings())

    def api_password(self, match, query, body, ip, method):
        try:
            d = json.loads((body or b"{}").decode("utf-8", "replace"))
        except ValueError:
            self._json(400, {"error": "bad json"})
            return
        current, new = d.get("current") or "", d.get("new") or ""
        admin = q1("SELECT pass_hash FROM admins LIMIT 1")
        if not admin or not verify_password(admin["pass_hash"], current):
            self._json(401, {"error": "wrong current password"})
            return
        if not STRONG_PW_RE.match(new):
            self._json(400, {"error":
                            "new password must be 10+ chars with a letter and a digit"})
            return
        now = int(time.time())
        with db(True) as c:
            c.execute("UPDATE admins SET pass_hash=?, updated_at=?",
                      (hash_password(new), now))
            c.execute("DELETE FROM sessions")
            c.execute("INSERT OR REPLACE INTO settings(key, value) "
                      "VALUES('pending_password_change','0')")
        self._json(200, {"ok": True, "message":
                         "Password updated — stored as PBKDF2-SHA256, 240k iterations"})

    def api_export(self, match, query, body, ip, method):
        kind = match.group(1)
        buf = io.StringIO()
        w = csv.writer(buf, quoting=csv.QUOTE_ALL)
        if kind == "inquiries":
            w.writerow(["id", "created_at", "ip", "name", "phone", "email",
                        "company", "product", "duration", "message", "status",
                        "ua", "referrer"])
            for r in q("SELECT * FROM inquiries ORDER BY id"):
                w.writerow([r["id"], now_iso(r["ts"]), r["ip"], r["name"],
                            r["phone"], r["email"], r["company"], r["product"],
                            r["duration"], r["message"], r["status"],
                            r["ua"], r["referrer"]])
        elif kind == "views":
            w.writerow(["time", "ip", "path", "ua", "referrer"])
            for r in q("SELECT ts, ip, path, ua, referrer FROM views "
                       "ORDER BY id"):
                w.writerow([now_iso(r["ts"]), r["ip"], r["path"],
                            r["ua"], r["referrer"]])
        elif kind == "logins":
            w.writerow(["time", "ip", "outcome", "ua"])
            for r in q("SELECT ts, ip, ok, ua FROM logins ORDER BY id DESC"):
                w.writerow([now_iso(r["ts"]), r["ip"],
                            "success" if r["ok"] else "failed", r["ua"]])
        else:  # events
            w.writerow(["time", "ip", "type", "severity", "detail", "path"])
            for r in q("SELECT ts, ip, type, severity, detail, path "
                       "FROM security_events ORDER BY id"):
                w.writerow([now_iso(r["ts"]), r["ip"], r["type"], r["severity"],
                            r["detail"], r["path"]])
        body_ = ("\ufeff" + buf.getvalue()).encode("utf-8")
        fname = "prime-%s-%s.csv" % (kind, time.strftime("%Y%m%d", time.gmtime()))
        self._respond(200, body_, "text/csv; charset=utf-8",
                      {"Content-Disposition": 'attachment; filename="%s"' % fname})

    def api_wipe(self, match, query, body, ip, method):
        d = wipe_analytics()
        self._json(200, d)


# ---------------------------------------------------------------- static pages

_PAGE_404 = (
    b"<!doctype html><html><head><meta charset='utf-8'>"
    b"<title>404</title><style>"
    b"body{font-family:Inter,system-ui,sans-serif;background:#F5F8FA;color:#142A3E;"
    b"display:grid;place-items:center;min-height:100vh;margin:0}"
    b"div{text-align:center}h1{font-size:3rem;margin:0 0 8px}"
    b"a{color:#3B79B4}p{color:#4B5E70}</style></head><body><div>"
    b"<h1>404</h1><p>Page not found.</p><p><a href=\"/\">Back to Prime Working</a>"
    b"</p></div></body></html>")

_PAGE_BLOCKED = (
    b"<!doctype html><html><head><meta charset='utf-8'>"
    b"<title>Access blocked</title><style>"
    b"body{font-family:Inter,system-ui,sans-serif;background:#F5F8FA;color:#142A3E;"
    b"display:grid;place-items:center;min-height:100vh;margin:0}"
    b"div{text-align:center}h1{font-size:2rem;margin:0 0 8px;color:#C0392B}"
    b"p{color:#4B5E70}</style></head><body><div><h1>Access blocked</h1>"
    b"<p>This address is temporarily blocked. Retry-After: 900s.</p>"
    b"</div></body></html>")


def main():
    bootstrap()
    t = threading.Thread(target=_background, daemon=True)
    t.start()
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    httpd.daemon_threads = True
    print("Prime Working server — site: http://%s:%d/   admin: http://%s:%d/admin/"
          % (HOST, PORT, HOST, PORT))
    if TRUST_PROXY:
        print("(TRUST_PROXY=1 — direct peer is loopback, so the first "
              "X-Forwarded-For value is used for IP tracking)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
