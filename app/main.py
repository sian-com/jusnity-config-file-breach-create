"""Lab document download portal (hardened solution branch).

Teaching-only app: business partners log in and download their own
invoice / delivery-note PDFs. All data is fictional.

Fixes on this branch (see README):
  * settings live outside the web root and are mounted into the app only
  * passwords are stored as salted PBKDF2-HMAC-SHA256 hashes (no key to decrypt)
  * probes for settings files and failed logins are recorded in security_events
    (the DB role can only append to that table)
"""
import base64
import hashlib
import os
import secrets
import sys
from pathlib import Path

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

SERVICE = "jusnity-doc-portal-lab"
VARIANT = "hardened-solution"
CONFIG_FILE = os.environ.get("LAB_CONFIG_FILE", "/run/lab-config/app.env")
WEB_ROOTS = ("/srv/portal", "/usr/share/nginx")

PBKDF2_ALGO = "pbkdf2_sha256"
PBKDF2_MIN_ITERATIONS = 600_000

SENSITIVE_SUFFIXES = (
    ".env", ".ini", ".conf", ".cfg", ".bak", ".old", ".orig", ".swp",
    ".sql", ".dump", ".yml", ".yaml", ".key", ".pem",
)
SENSITIVE_FIRST_SEGMENTS = ("config", "backup", "backups")


def load_config(path: str) -> dict:
    resolved = str(Path(path).resolve())
    if any(resolved == root or resolved.startswith(root + "/") for root in WEB_ROOTS):
        raise RuntimeError("settings file must not be placed inside a web root")
    cfg = {}
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        cfg[key.strip()] = value.strip()
    return cfg


CFG = load_config(CONFIG_FILE)
SESSIONS: dict[str, int] = {}

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def db_connect():
    return psycopg.connect(
        host=CFG["DB_HOST"],
        port=int(CFG.get("DB_PORT", "5432")),
        dbname=CFG["DB_NAME"],
        user=CFG["DB_USER"],
        password=CFG["DB_PASSWORD"],
        connect_timeout=3,
    )


def hash_password(plain: str, iterations: int = PBKDF2_MIN_ITERATIONS) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", plain.encode("utf-8"), salt, iterations)
    return f"{PBKDF2_ALGO}${iterations}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


_DUMMY_HASH = hash_password("dummy-password-for-timing")


def verify_password(plain: str, stored: str) -> bool:
    try:
        algo, iters, salt_b64, digest_b64 = stored.split("$")
        iterations = int(iters)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
    except (ValueError, TypeError):
        return False
    if algo != PBKDF2_ALGO or iterations < PBKDF2_MIN_ITERATIONS:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", plain.encode("utf-8"), salt, iterations)
    return secrets.compare_digest(actual, expected)


def client_ip(request: Request) -> str:
    ip = request.headers.get("x-real-ip") or (request.client.host if request.client else "")
    return (ip or "unknown")[:64]


def sanitize_log_text(value: str, limit: int) -> str:
    cleaned = "".join(
        f"\\x{ord(ch):02x}" if ord(ch) < 0x20 or ord(ch) == 0x7F else ch
        for ch in value
    )
    return cleaned[:limit]


def record_event(event_type: str, target: str, source_ip: str) -> None:
    # Never pass passwords or DB credentials here.
    try:
        with db_connect() as conn:
            conn.execute(
                "INSERT INTO security_events (event_type, target, source_ip) VALUES (%s, %s, %s)",
                (
                    sanitize_log_text(event_type, 64),
                    sanitize_log_text(target, 200),
                    sanitize_log_text(source_ip, 64),
                ),
            )
    except psycopg.Error as exc:
        print(f"security_events insert failed: {exc.sqlstate}", file=sys.stderr)


def is_sensitive_path(path: str) -> bool:
    segments = [s for s in path.lower().split("/") if s]
    if any(s.startswith(".") and s != ".well-known" for s in segments):
        return True
    if segments and segments[0].split("\x00", 1)[0] in SENSITIVE_FIRST_SEGMENTS:
        return True
    if segments:
        last = segments[-1]
        last_before_nul = last.split("\x00", 1)[0]
        if last.endswith(SENSITIVE_SUFFIXES) or last_before_nul.endswith(SENSITIVE_SUFFIXES):
            return True
    return False


@app.middleware("http")
async def block_and_record_probes(request: Request, call_next):
    path = request.url.path
    if is_sensitive_path(path):
        record_event("sensitive_path_probe", path, client_ip(request))
        return JSONResponse({"detail": "not_found"}, status_code=404)
    return await call_next(request)


def make_pdf(doc_no: str, title: str) -> bytes:
    body = (
        "%PDF-1.4\n"
        f"% lab demo document {doc_no}\n"
        f"% {title}\n"
        "1 0 obj << /Type /Catalog >> endobj\n"
        "trailer << /Root 1 0 R >>\n"
        "%%EOF\n"
    )
    return body.encode("utf-8")


def current_account(request: Request):
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return None
    return SESSIONS.get(auth[7:].strip())


@app.get("/ready")
def ready():
    with db_connect() as conn:
        count = conn.execute("SELECT count(account_id) FROM portal_accounts").fetchone()[0]
    return {"service": SERVICE, "variant": VARIANT, "accounts_seeded": count}


@app.post("/api/login")
async def login(request: Request):
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"detail": "invalid_request"}, status_code=400)
    if not isinstance(body, dict):
        return JSONResponse({"detail": "invalid_request"}, status_code=400)
    email = str(body.get("email", ""))[:200]
    password = str(body.get("password", ""))[:200]
    if "\x00" in email:
        verify_password(password, _DUMMY_HASH)
        record_event("login_failed", email, client_ip(request))
        return JSONResponse({"detail": "invalid_credentials"}, status_code=401)
    with db_connect() as conn:
        row = conn.execute(
            "SELECT account_id, company_name, password_hash FROM portal_accounts WHERE email = %s",
            (email,),
        ).fetchone()
    ok = verify_password(password, row[2] if row else _DUMMY_HASH) and row is not None
    if not ok:
        record_event("login_failed", email, client_ip(request))
        return JSONResponse({"detail": "invalid_credentials"}, status_code=401)
    token = secrets.token_urlsafe(24)
    SESSIONS[token] = row[0]
    return {"token": token, "company_name": row[1]}


@app.get("/api/documents")
def list_documents(request: Request):
    account_id = current_account(request)
    if account_id is None:
        return JSONResponse({"detail": "authentication_required"}, status_code=401)
    with db_connect() as conn:
        rows = conn.execute(
            "SELECT doc_id, doc_no, doc_type, title, issued_on::text FROM portal_documents "
            "WHERE account_id = %s ORDER BY doc_id",
            (account_id,),
        ).fetchall()
    items = [
        {"doc_id": r[0], "doc_no": r[1], "doc_type": r[2], "title": r[3], "issued_on": r[4]}
        for r in rows
    ]
    return {"count": len(items), "items": items}


@app.get("/api/documents/{doc_id}/pdf")
def download_document(doc_id: int, request: Request):
    account_id = current_account(request)
    if account_id is None:
        return JSONResponse({"detail": "authentication_required"}, status_code=401)
    with db_connect() as conn:
        row = conn.execute(
            "SELECT doc_no, title FROM portal_documents WHERE doc_id = %s AND account_id = %s",
            (doc_id, account_id),
        ).fetchone()
    if row is None:
        return JSONResponse({"detail": "not_found"}, status_code=404)
    return Response(
        make_pdf(row[0], row[1]),
        media_type="application/pdf",
        headers={"Cache-Control": "no-store"},
    )
