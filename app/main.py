"""Lab document download portal (vulnerable main branch).

Teaching-only app: business partners log in and download their own
invoice / delivery-note PDFs. All data is fictional.

Intentional weaknesses on this branch (see README):
  * settings are read from a dotenv file that sits inside the web root
  * passwords are stored with a reversible XOR "encryption" whose key is
    in the same settings file
  * probes for settings files and failed logins are not recorded
"""
import base64
import hashlib
import os
import secrets
from pathlib import Path

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

SERVICE = "jusnity-doc-portal-lab"
VARIANT = "vulnerable-main"
CONFIG_FILE = os.environ.get("LAB_CONFIG_FILE", "/srv/portal/.env")


def load_config(path: str) -> dict:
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


def _keystream(length: int) -> bytes:
    key = hashlib.sha256(CFG["PASSWORD_ENC_KEY"].encode("utf-8")).digest()
    return bytes(key[i % len(key)] for i in range(length))


def encrypt_password(plain: str) -> str:
    # Reversible on purpose: anyone holding PASSWORD_ENC_KEY can decrypt it.
    data = plain.encode("utf-8")
    return base64.b64encode(bytes(a ^ b for a, b in zip(data, _keystream(len(data))))).decode("ascii")


def verify_password(plain: str, stored: str) -> bool:
    return secrets.compare_digest(encrypt_password(plain), stored)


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
        count = conn.execute("SELECT count(*) FROM portal_accounts").fetchone()[0]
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
    with db_connect() as conn:
        row = conn.execute(
            "SELECT account_id, company_name, password_enc FROM portal_accounts WHERE email = %s",
            (email,),
        ).fetchone()
    if row is None or not verify_password(password, row[2]):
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
