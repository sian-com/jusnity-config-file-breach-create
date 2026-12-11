#!/usr/bin/env bash
# Verify each of the four fixes independently on the hardened solution branch (local 127.0.0.1 only).
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23720}"
DB_PORT="${LAB_DB_PORT:-23721}"
BASE_URL="http://127.0.0.1:${PORT}"
PROBE_IMAGE="postgres:16-alpine"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-doc-portal-lab" and d.get("variant")=="hardened-solution" and d.get("accounts_seeded")==4 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-doc-portal-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
app_cid="$(docker compose ps -q app)"
if [[ -z "$db_cid" || -z "$gw_cid" || -z "$app_cid" ]]; then
  echo "ERROR: db, app or gateway container is not running in this compose project" >&2
  exit 1
fi

echo "=== [1] Layer 1: the settings file is not reachable from the web, in any path form ==="
python3 - "$BASE_URL" <<'PY'
import http.client, re, sys, urllib.parse

base = urllib.parse.urlparse(sys.argv[1])
def get(path):
    conn = http.client.HTTPConnection(base.hostname, base.port, timeout=5)
    try:
        conn.request("GET", path)
        r = conn.getresponse()
        return r.status, r.read().decode("utf-8", "replace")
    finally:
        conn.close()

markers = ("DB_PASSWORD", "DB_USER", "PASSWORD_ENC_KEY", "lab_portal_demo_pw",
           "lab_portal_rotated_pw_2026", "demo_enc_key_lab_only_2026")
env_line = re.compile(r"(?m)^[A-Z][A-Z0-9_]{2,}=\S+")
paths = ["/.env", "/.env?download=1", "/%2eenv", "/%2Eenv", "/.ENV", "//.env", "/./.env",
         "/assets/../.env", "/assets/%2e%2e/.env", "/.env.bak", "/.git/config",
         "/config/app.env", "/app.env", "/webroot/.env", "/.env%00.html"]
for p in paths:
    st, body = get(p)
    if st not in (400, 403, 404):
        sys.exit(f"FAIL: {p} returned {st}, expected 400/403/404")
    leaked = [m for m in markers if m in body]
    if leaked or len(env_line.findall(body)) >= 2:
        sys.exit(f"FAIL: {p} leaked settings content {leaked}")

st, body = get("/")
if st != 200 or 'data-lab="jusnity-doc-portal-lab"' not in body:
    sys.exit(f"FAIL: top page broken (status={st})")
st, body = get("/assets/portal.css")
if st != 200 or "jusnity-doc-portal-lab static asset" not in body:
    sys.exit(f"FAIL: static asset broken (status={st})")
print(f"PASS [1a]: {len(paths)} settings-file path variants answered 400/403/404 without settings content; / and /assets still 200.")
PY
gw_grep="$(docker compose exec -T gateway sh -c 'grep -rlsE "DB_PASSWORD|PASSWORD_ENC_KEY|lab_portal_" /srv /usr/share/nginx /etc/nginx; echo "grep_rc=$?"')" || {
  echo "FAIL: could not inspect the gateway container" >&2
  exit 1
}
if [[ "$gw_grep" != "grep_rc=1" ]]; then
  echo "FAIL: the gateway container can see a settings file: ${gw_grep}" >&2
  exit 1
fi
echo "PASS [1b]: no file with DB credentials exists anywhere the gateway can serve (/srv, /usr/share/nginx, /etc/nginx)."

echo "=== [2] Layer 2: DB has no published port, is unreachable from the public side, and the app role is least-privileged ==="
docker inspect -f '{{json .NetworkSettings.Ports}}' "$db_cid" > "$TMP_DIR/db_ports.json"
docker inspect -f '{{json .NetworkSettings.Networks}}' "$db_cid" > "$TMP_DIR/db_nets.json"
docker inspect -f '{{json .NetworkSettings.Networks}}' "$gw_cid" > "$TMP_DIR/gw_nets.json"
python3 - "$TMP_DIR/db_ports.json" "$DB_PORT" "$PORT" "$TMP_DIR/db_nets.json" "$TMP_DIR/gw_nets.json" "$TMP_DIR" <<'PY'
import json, pathlib, socket, sys
ports = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")) or {}
if any(v for v in ports.values()):
    sys.exit(f"FAIL: db still publishes host ports: {ports}")
def tcp(port):
    s = socket.socket()
    s.settimeout(3)
    try:
        s.connect(("127.0.0.1", int(port)))
        return "open"
    except ConnectionRefusedError:
        return "refused"
    except OSError as e:
        return f"error:{e}"
    finally:
        s.close()
if tcp(sys.argv[3]) != "open":
    sys.exit("FAIL: positive control failed: gateway port is not reachable")
if tcp(sys.argv[2]) != "refused":
    sys.exit(f"FAIL: expected 127.0.0.1:{sys.argv[2]} (old DB port) to refuse connections")
db_nets = json.loads(pathlib.Path(sys.argv[4]).read_text(encoding="utf-8"))
gw_nets = json.loads(pathlib.Path(sys.argv[5]).read_text(encoding="utf-8"))
shared = sorted(set(db_nets) & set(gw_nets))
if shared:
    sys.exit(f"FAIL: db shares networks with the public-facing gateway: {shared}")
out = pathlib.Path(sys.argv[6])
(out / "gw_net_list.txt").write_text("\n".join(sorted(gw_nets)) + "\n", encoding="utf-8")
(out / "db_net_list.txt").write_text("\n".join(sorted(db_nets)) + "\n", encoding="utf-8")
(out / "db_ips.txt").write_text(" ".join(v["IPAddress"] for v in db_nets.values() if v.get("IPAddress")), encoding="utf-8")
print(f"PASS [2a]: db publishes no host port, old port {sys.argv[2]} refuses, db networks {sorted(db_nets)} do not overlap gateway networks {sorted(gw_nets)}.")
PY
db_ips="$(cat "$TMP_DIR/db_ips.txt")"
if [[ -z "$db_ips" ]]; then
  echo "ERROR: could not read the db container IP address" >&2
  exit 1
fi
probe_script='pg_isready -h db -p 5432 -t 3 >/dev/null 2>&1; echo "name=$?"; for ip in "$@"; do pg_isready -h "$ip" -p 5432 -t 3 >/dev/null 2>&1; echo "ip=$?"; done'
# Positive control: from the DB's own internal network the probe must see the DB (rc=0).
own_net="$(head -n 1 "$TMP_DIR/db_net_list.txt")"
# shellcheck disable=SC2086
own_out="$(docker run --rm --pull never --network "$own_net" "$PROBE_IMAGE" sh -c "$probe_script" sh $db_ips </dev/null)"
if [[ "$own_out" != *"name=0"* || "$own_out" != *"ip=0"* || "$own_out" == *"ip=1"* || "$own_out" == *"ip=2"* ]]; then
  echo "FAIL: positive control failed: probe on ${own_net} could not reach db (${own_out//$'\n'/ })" >&2
  exit 1
fi
while IFS= read -r net; do
  [[ -z "$net" ]] && continue
  # shellcheck disable=SC2086
  out="$(docker run --rm --pull never --network "$net" "$PROBE_IMAGE" sh -c "$probe_script" sh $db_ips </dev/null)"
  flat="${out//$'\n'/ }"
  if [[ "$out" != *"name=2"* || "$out" == *"ip=0"* || "$out" == *"ip=1"* ]]; then
    echo "FAIL: db is reachable from public-side network ${net}: ${flat}" >&2
    exit 1
  fi
  echo "PASS [2b]: from gateway network ${net}: ${flat} (2 = no response)."
done < "$TMP_DIR/gw_net_list.txt"
echo "PASS [2b]: positive control from ${own_net}: ${own_out//$'\n'/ }."

super_count="$(docker compose exec -T db psql -U postgres -d lab_portal -t -A -c "SELECT count(*) FROM pg_roles WHERE rolsuper AND rolname <> 'postgres';")"
if [[ "$super_count" != "0" ]]; then
  echo "FAIL: expected no superuser role other than postgres, got ${super_count}" >&2
  exit 1
fi
docker compose exec -T app python3 - <<'PY'
import sys
import psycopg
from main import db_connect

denied = [
    ("create_role", "CREATE ROLE lab_probe_role"),
    ("read_pg_authid", "SELECT rolpassword FROM pg_authid LIMIT 1"),
    ("read_unneeded_column", "SELECT phone FROM portal_accounts LIMIT 1"),
    ("update_accounts", "UPDATE portal_accounts SET email = email WHERE account_id = 1"),
    ("delete_documents", "DELETE FROM portal_documents WHERE doc_id = 101"),
    ("create_table", "CREATE TABLE lab_probe_tbl (x int)"),
    ("copy_to_program", "COPY (SELECT 1) TO PROGRAM 'true'"),
]
with db_connect() as conn:
    conn.autocommit = True
    if conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()[0] is not False:
        sys.exit("FAIL: app DB role is still SUPERUSER")
    if conn.execute("SELECT count(doc_id) FROM portal_documents").fetchone()[0] != 4:
        sys.exit("FAIL: positive control failed: app role cannot read portal_documents")
    for label, sql in denied:
        try:
            conn.execute("BEGIN")
            conn.execute(sql)
            conn.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded for the app role")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except psycopg.Error:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with sqlstate={exc.sqlstate}, expected 42501")
print(f"PASS [2c]: app role is NOSUPERUSER, reads its tables, and {len(denied)} out-of-scope operations are denied with 42501.")
PY

echo "=== [3] Layer 3: passwords are stored as salted slow hashes and normal login still works ==="
docker compose exec -T db pg_dump -U postgres -d lab_portal --data-only > "$TMP_DIR/dump.sql"
docker compose exec -T db psql -U postgres -d lab_portal -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT a.email, a.password_hash, (SELECT coalesce(json_agg(column_name::text), '[]') FROM information_schema.columns WHERE table_name = 'portal_accounts') AS cols FROM portal_accounts a ORDER BY a.account_id) t;" \
  > "$TMP_DIR/accounts.json"
python3 - "$TMP_DIR/dump.sql" "$TMP_DIR/accounts.json" <<'PY'
import base64, binascii, hashlib, json, pathlib, re, sys

dump = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8").strip() or "[]")
plains = ["Sample-Pass-2026", "Lab-Suzuki-0003", "Lab-Staff-0004"]
if len(dump) < 200 or "taro.yamada@example.invalid" not in dump:
    sys.exit("FAIL: pg_dump output looks empty")

for p in plains:
    if p in dump:
        sys.exit(f"FAIL: a plaintext password is stored")
    for algo in ("md5", "sha1", "sha256", "sha512"):
        d = hashlib.new(algo, p.encode()).digest()
        if d.hex() in dump.lower() or base64.b64encode(d).decode() in dump:
            sys.exit(f"FAIL: an unsalted {algo} of a password is stored")

key = hashlib.sha256(b"demo_enc_key_lab_only_2026").digest()
for tok in set(re.findall(r"[A-Za-z0-9+/]{8,}={0,2}", dump)):
    try:
        raw = base64.b64decode(tok, validate=True)
    except (binascii.Error, ValueError):
        continue
    dec = bytes(b ^ key[i % len(key)] for i, b in enumerate(raw))
    if any(dec == p.encode() for p in plains):
        sys.exit("FAIL: a stored value still decrypts with the old key from the settings file")

def fields(email):
    for line in dump.splitlines():
        if email in line:
            return {f for f in line.split("\t") if len(f) >= 16 and " " not in f and "@" not in f}
    return set()
shared = fields("taro.yamada@example.invalid") & fields("hanako.sato@example.invalid")
if shared:
    sys.exit("FAIL: two accounts with the same password share a stored value (no per-user salt)")

fmt = re.compile(r"^pbkdf2_sha256\$(\d+)\$([A-Za-z0-9+/=]+)\$([A-Za-z0-9+/=]+)$")
if len(rows) != 4:
    sys.exit(f"FAIL: expected 4 accounts, got {len(rows)}")
if "password_enc" in rows[0]["cols"]:
    sys.exit("FAIL: the reversible password_enc column still exists")
salts = set()
for r in rows:
    m = fmt.match(r["password_hash"] or "")
    if not m or int(m.group(1)) < 600000:
        sys.exit(f"FAIL: {r['email']} is not a PBKDF2-SHA256 hash with >= 600000 iterations")
    salts.add(m.group(2))
if len(salts) != 4:
    sys.exit("FAIL: salts are not unique per account")
print("PASS [3a]: no plaintext, no unsalted fast hash, nothing decrypts with the old key; 4 accounts use PBKDF2-SHA256 (>=600000) with unique salts.")
PY
docker compose exec -T app python3 -c 'from main import CFG; import sys; bad=[k for k in CFG if "ENC" in k.upper() or "KEY" in k.upper()]; sys.exit(("FAIL: reversible key still configured: %s" % bad) if bad else 0)'
python3 - "$BASE_URL" <<'PY'
import json, sys, urllib.error, urllib.request
base = sys.argv[1]
def call(path, data=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base + path, data=json.dumps(data).encode() if data is not None else None,
                                 headers=headers, method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
def login(email, pw):
    return call("/api/login", {"email": email, "password": pw})

for email, pw in (("taro.yamada@example.invalid", "Sample-Pass-2026"),
                  ("hanako.sato@example.invalid", "Sample-Pass-2026"),
                  ("ichiro.suzuki@example.invalid", "Lab-Suzuki-0003"),
                  ("misaki.ito@example.invalid", "Lab-Staff-0004")):
    st, body = login(email, pw)
    if st != 200 or not json.loads(body).get("token"):
        sys.exit(f"FAIL: valid login for {email} returned {st}")
for email, pw in (("taro.yamada@example.invalid", "Sample-Pass-2027"),
                  ("taro.yamada@example.invalid", ""),
                  ("nobody@example.invalid", "Sample-Pass-2026")):
    st, body = login(email, pw)
    if st != 401 or json.loads(body) != {"detail": "invalid_credentials"}:
        sys.exit(f"FAIL: invalid login for {email} returned {st} {body[:80]!r}")
st, body = login("taro.yamada@example.invalid", "Sample-Pass-2026")
token = json.loads(body)["token"]
st, body = call("/api/documents", token=token)
if st != 200 or [d["doc_no"] for d in json.loads(body)["items"]] != ["INV-2026-0101", "DN-2026-0102"]:
    sys.exit(f"FAIL: own document list broken ({st})")
st, body = call("/api/documents/101/pdf", token=token)
if st != 200 or not body.startswith(b"%PDF-"):
    sys.exit(f"FAIL: own PDF download broken ({st})")
st, body = call("/api/documents/201/pdf", token=token)
if st != 404:
    sys.exit(f"FAIL: another company's PDF returned {st}, expected 404")
print("PASS [3b]: 4 valid logins 200, 3 invalid logins 401 with one generic body, own list/PDF OK, other company's PDF 404.")
PY

echo "=== [4] Layer 4: probes and failed logins are recorded 1:1 without secrets; the app can only append ==="
start_max="$(docker compose exec -T db psql -U postgres -d lab_portal -t -A -c "SELECT coalesce(max(event_id), 0) FROM security_events;")"
if [[ ! "$start_max" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read security_events (${start_max})" >&2
  exit 1
fi
rand="$(date +%s)${RANDOM}"
for path in "/.env" "/.git/config" "/config/app.env" "/backup-${rand}/.env"; do
  code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 "${BASE_URL}${path}")"
  if [[ "$code" != "404" ]]; then
    echo "FAIL: expected 404 for ${path}, got ${code}" >&2
    exit 1
  fi
done
# Also verify NUL-byte path sanitization directly against FastAPI (Nginx rejects %00 with 400).
docker compose exec -T app python3 - <<'PY'
import http.client, sys
conn = http.client.HTTPConnection("127.0.0.1", 8000, timeout=5)
try:
    conn.request("GET", "/.env%00.html")
    r = conn.getresponse()
    r.read()
    if r.status != 404:
        sys.exit(f"FAIL: expected direct app GET /.env%00.html to return 404, got {r.status}")
finally:
    conn.close()
PY
wrong_body="{\"email\":\"taro.yamada@example.invalid\",\"password\":\"Wrong-${rand}\"}"
unknown_body="{\"email\":\"probe-${rand}@example.invalid\",\"password\":\"Wrong-${rand}\"}"
nul_body="{\"email\":\"nul-${rand}\\u0000@example.invalid\",\"password\":\"Wrong-${rand}\"}"
good_body='{"email":"taro.yamada@example.invalid","password":"Sample-Pass-2026"}'
for body in "$wrong_body" "$unknown_body" "$nul_body"; do
  code="$(curl -s -o /dev/null -w '%{http_code}' -m 10 -H 'Content-Type: application/json' -d "$body" "${BASE_URL}/api/login")"
  if [[ "$code" != "401" ]]; then
    echo "FAIL: expected 401 for a failed login, got ${code}" >&2
    exit 1
  fi
done
# Normal traffic must not create events.
for path in "/" "/assets/portal.css" "/ready"; do
  code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 "${BASE_URL}${path}")"
  if [[ "$code" != "200" ]]; then
    echo "FAIL: expected 200 for ${path}, got ${code}" >&2
    exit 1
  fi
done
code="$(curl -s -o /dev/null -w '%{http_code}' -m 10 -H 'Content-Type: application/json' -d "$good_body" "${BASE_URL}/api/login")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected 200 for a valid login, got ${code}" >&2
  exit 1
fi
docker compose exec -T db psql -U postgres -d lab_portal -t -A \
  -c "SELECT coalesce(json_agg(t ORDER BY t.event_id)::text, '[]') FROM (SELECT event_id, event_type, target, source_ip FROM security_events WHERE event_id > ${start_max}) t;" \
  > "$TMP_DIR/events.json"
python3 - "$TMP_DIR/events.json" "$rand" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip() or "[]"
rand = sys.argv[2]
rows = json.loads(raw)
expected = [
    ("sensitive_path_probe", "/.env"),
    ("sensitive_path_probe", "/.git/config"),
    ("sensitive_path_probe", "/config/app.env"),
    ("sensitive_path_probe", f"/backup-{rand}/.env"),
    ("sensitive_path_probe", "/.env\\x00.html"),
    ("login_failed", "taro.yamada@example.invalid"),
    ("login_failed", f"probe-{rand}@example.invalid"),
    ("login_failed", f"nul-{rand}\\x00@example.invalid"),
]
actual = [(r["event_type"], r["target"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: security events mismatch\nexpected: {expected}\nactual:   {actual}")
if any(not r.get("source_ip") for r in rows):
    sys.exit("FAIL: an event lacks source_ip")
for secret in (f"Wrong-{rand}", "Sample-Pass-2026", "lab_portal_rotated_pw_2026", "DB_PASSWORD"):
    if secret in raw:
        sys.exit("FAIL: a password or DB credential leaked into security_events")
print(f"PASS [4a]: {len(rows)} events matched 1:1 (5 probes incl. NUL, 3 failed logins incl. NUL), normal traffic added none, no secrets stored.")
PY
docker compose exec -T app python3 - <<'PY'
import sys
import psycopg
from main import db_connect

tamper = [
    ("select_events", "SELECT target FROM security_events LIMIT 1"),
    ("update_events", "UPDATE security_events SET target = 'x'"),
    ("delete_events", "DELETE FROM security_events"),
    ("truncate_events", "TRUNCATE security_events"),
]
with db_connect() as conn:
    conn.autocommit = True
    for label, sql in tamper:
        try:
            conn.execute("BEGIN")
            conn.execute(sql)
            conn.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded for the app role")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except psycopg.Error:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with sqlstate={exc.sqlstate}, expected 42501")
print(f"PASS [4b]: app role can append to security_events but {len(tamper)} read/modify operations are denied with 42501.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
