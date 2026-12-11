#!/usr/bin/env bash
# solution（4層修正済み）を1層ずつ独立に検証する。どれか1層でも修正を戻すと失敗する。
# 127.0.0.1 の自分のラボだけを対象にする。第三者のシステムへは実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
EDGE_PORT="${LAB_PORT:-24840}"
HQ_PORT="${LAB_HQ_PORT:-24841}"
EDGE_URL="http://127.0.0.1:${EDGE_PORT}"
HQ_URL="http://127.0.0.1:${HQ_PORT}"
ADMIN_KEY="demo_edge_admin_key_change_me"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# 期待する HTTP ステータスと JSON 本文（完全一致）を確かめる
expect_json() {
  local label="$1" want_code="$2" want_body="$3"; shift 3
  local code
  code="$(curl -s -o "$TMP_DIR/body.json" -w '%{http_code}' -m 5 "$@")"
  [[ "$code" == "$want_code" ]] || fail "${label}: expected HTTP ${want_code}, got ${code}"
  python3 - "$TMP_DIR/body.json" "$want_body" "$label" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
try:
    got = json.loads(raw)
except Exception:
    sys.exit(f"FAIL: {sys.argv[3]}: body is not JSON: {raw[:200]!r}")
if got != json.loads(sys.argv[2]):
    sys.exit(f"FAIL: {sys.argv[3]}: unexpected body {got}")
for marker in ("山田 太郎", "090-0000-00", "@example.invalid", "東京都サンプル区", "tok_svc_site_sync", "demo_edge_admin_key"):
    if marker in raw:
        sys.exit(f"FAIL: {sys.argv[3]}: sensitive marker {marker!r} in denied response")
PY
}

echo "=== [0] Waiting for lab readiness (edge ${EDGE_URL}/ready, hq ${HQ_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  hq_resp="$(curl -fsS -m 2 "${HQ_URL}/ready" 2>/dev/null || true)"
  edge_resp="$(curl -fsS -m 3 "${EDGE_URL}/ready" 2>/dev/null || true)"
  if python3 - "$hq_resp" "$edge_resp" <<'PY' 2>/dev/null
import json, sys
hq = json.loads(sys.argv[1]); edge = json.loads(sys.argv[2])
ok = (hq.get("service") == "jusnity-lab-d210-hq" and hq.get("variant") == "hardened-solution"
      and hq.get("contacts_seeded") == 6
      and edge.get("service") == "jusnity-lab-d210-edge" and edge.get("hq_reachable") is True)
sys.exit(0 if ok else 1)
PY
  then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || { echo "ERROR: jusnity-lab-d210 (hardened-solution) did not become ready on ${EDGE_URL} / ${HQ_URL}" >&2; exit 1; }

start_max_id="$(docker compose exec -T db psql -U postgres -d lab_hq -t -A -c "SELECT coalesce(max(log_id), 0) FROM lab_pi_access_log;")"
[[ "$start_max_id" =~ ^[0-9]+$ ]] || fail "could not read lab_pi_access_log max id (got '${start_max_id}')"

echo "=== [1] Layer 1: edge management API requires the admin key and never returns secrets ==="
denied='{"detail": "admin_authentication_required"}'
expect_json "backup without key" 401 "$denied" "${EDGE_URL}/mgmt/config/backup"
expect_json "backup with empty key" 401 "$denied" -H "X-Admin-Key;" "${EDGE_URL}/mgmt/config/backup"
expect_json "backup with wrong key" 401 "$denied" -H "X-Admin-Key: wrong_key_123" "${EDGE_URL}/mgmt/config/backup"
expect_json "backup with key prefix" 401 "$denied" -H "X-Admin-Key: demo_edge_admin" "${EDGE_URL}/mgmt/config/backup"

code="$(curl -s -o "$TMP_DIR/backup_ok.json" -w '%{http_code}' -m 5 -H "X-Admin-Key: ${ADMIN_KEY}" "${EDGE_URL}/mgmt/config/backup")"
[[ "$code" == "200" ]] || fail "backup with correct admin key: expected 200, got ${code}"
python3 - "$TMP_DIR/backup_ok.json" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
d = json.loads(raw)
cfg = d.get("config") or {}
if d.get("secrets_redacted") is not True:
    sys.exit("FAIL: backup did not declare secrets_redacted")
if cfg.get("device_name") != "lab-edge-site-overseas-01" or cfg.get("site_code") != "SITE-OVERSEAS-01":
    sys.exit(f"FAIL: backup config lost non-secret fields: {cfg}")
if (cfg.get("site_sync_account") or {}).get("api_token") != "***redacted***":
    sys.exit("FAIL: site sync token is not redacted in admin backup")
for marker in ("tok_svc_site_sync", "demo_edge_admin_key_change_me"):
    if marker in raw:
        sys.exit(f"FAIL: secret {marker!r} present in admin backup")
PY
echo "PASS [1]: no/empty/wrong/prefix admin key -> 401 without secrets; correct key -> 200 with secrets redacted."

echo "=== [2] Layer 2: relay allowlist, HQ-side branch denial, network segmentation, port bindings, non-root ==="
code="$(curl -s -o "$TMP_DIR/ship.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer tok_branch_user_01" "${EDGE_URL}/relay/api/branch/shipments")"
[[ "$code" == "200" ]] || fail "branch user shipments via edge: expected 200, got ${code}"
python3 - "$TMP_DIR/ship.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if [x.get("shipment_code") for x in d.get("items", [])] != ["SHP-0001", "SHP-0002", "SHP-0003"]:
    sys.exit(f"FAIL: unexpected shipments via edge: {d}")
PY

relay_denied='{"detail": "relay_path_not_allowed"}'
expect_json "relay contacts (staff token)" 403 "$relay_denied" -H "Authorization: Bearer tok_hq_privacy_officer" "${EDGE_URL}/relay/api/contacts"
expect_json "relay dotdot" 403 "$relay_denied" --path-as-is -H "Authorization: Bearer tok_hq_privacy_officer" "${EDGE_URL}/relay/api/branch/../contacts"
expect_json "relay encoded dotdot" 403 "$relay_denied" -H "Authorization: Bearer tok_hq_privacy_officer" "${EDGE_URL}/relay/api/branch/%2e%2e/contacts"
expect_json "relay nested dotdot" 403 "$relay_denied" --path-as-is -H "Authorization: Bearer tok_hq_privacy_officer" "${EDGE_URL}/relay/api/branch/shipments/../../contacts"
expect_json "relay ready (not allowlisted)" 403 "$relay_denied" "${EDGE_URL}/relay/ready"

# 本社側の多重防御：拠点機器経由の印が付いた個人情報要求は、正規の職員トークンでも拒否（記録は層4で確認）
expect_json "HQ denies branch-edge entry" 403 '{"detail": "forbidden"}' -H "Authorization: Bearer tok_hq_privacy_officer" -H "X-Lab-Entry: branch-edge" "${HQ_URL}/api/contacts"

reach="$(docker compose exec -T edge python3 -c '
import json, socket, urllib.request
out = []
try:
    socket.create_connection(("db", 5432), timeout=2).close()
    out.append("DB_REACHABLE")
except Exception as e:
    out.append("DB_BLOCKED:" + type(e).__name__)
try:
    with urllib.request.urlopen("http://hq:8000/ready", timeout=3) as r:
        out.append("HQ_OK" if json.loads(r.read()).get("service") == "jusnity-lab-d210-hq" else "HQ_WRONG")
except Exception as e:
    out.append("HQ_FAIL:" + type(e).__name__)
print(" ".join(out))
')"
[[ "$reach" == DB_BLOCKED:*" HQ_OK" ]] || fail "edge must reach hq but not db:5432, got '${reach}'"

hq_db="$(docker compose exec -T hq python3 -c '
import socket
try:
    socket.create_connection(("db", 5432), timeout=2).close(); print("DB_OK")
except Exception as e:
    print("DB_FAIL:" + type(e).__name__)
')"
[[ "$hq_db" == "DB_OK" ]] || fail "hq must reach db:5432, got '${hq_db}'"

edge_cid="$(docker compose ps -q edge)"; hq_cid="$(docker compose ps -q hq)"; db_cid="$(docker compose ps -q db)"
[[ -n "$edge_cid" && -n "$hq_cid" && -n "$db_cid" ]] || fail "missing container id (edge='${edge_cid}' hq='${hq_cid}' db='${db_cid}')"
python3 - "$edge_cid" "$hq_cid" "$db_cid" "$EDGE_PORT" "$HQ_PORT" <<'PY'
import json, subprocess, sys
edge, hq, db, edge_port, hq_port = sys.argv[1:6]
def ports(cid):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)) or {}
def nets(cid):
    return sorted(json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", cid], text=True)).keys())
def only_local(binds, port):
    return isinstance(binds, list) and len(binds) == 1 and binds[0].get("HostIp") == "127.0.0.1" and binds[0].get("HostPort") == port
if any(v for v in ports(db).values()):
    sys.exit(f"FAIL: db publishes host ports: {ports(db)}")
pe, ph = ports(edge), ports(hq)
if not only_local(pe.get("8080/tcp"), edge_port) or any(v for k, v in pe.items() if k != "8080/tcp"):
    sys.exit(f"FAIL: edge binding is not strictly 127.0.0.1:{edge_port}: {pe}")
if not only_local(ph.get("8000/tcp"), hq_port) or any(v for k, v in ph.items() if k != "8000/tcp"):
    sys.exit(f"FAIL: hq binding is not strictly 127.0.0.1:{hq_port}: {ph}")
ne, nd = nets(edge), nets(db)
if set(ne) & set(nd):
    sys.exit(f"FAIL: edge and db share a network: edge={ne} db={nd}")
PY

for svc in edge hq; do
  uid="$(docker compose exec -T "$svc" python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
  [[ "$uid" =~ ^[0-9]+$ && "$uid" != "0" ]] || fail "${svc} PID 1 runs as root or unknown (uid='${uid}')"
done
echo "PASS [2]: relay allowlist (5 denials + shipments OK), HQ denies branch-edge entry, edge cannot reach db, 127.0.0.1-only bindings, non-root PID 1."

echo "=== [3] Layer 3: HQ account status, role-based PI access, and least-privilege DB role ==="
code="$(curl -s -D "$TMP_DIR/staff_hdr.txt" -o "$TMP_DIR/staff.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer tok_hq_privacy_officer" "${HQ_URL}/api/contacts")"
[[ "$code" == "200" ]] || fail "pi_reader contacts: expected 200, got ${code}"
grep -qi '^cache-control: no-store' "$TMP_DIR/staff_hdr.txt" || fail "contacts response lacks Cache-Control: no-store"
python3 - "$TMP_DIR/staff.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
items = d.get("items") or []
codes = [x.get("contact_code") for x in items]
if d.get("count") != 6 or codes != ["EM-001", "EM-002", "EM-003", "PC-001", "PC-002", "PC-003"]:
    sys.exit(f"FAIL: pi_reader did not get the 6 contacts: {codes}")
want = {"contact_code", "category", "full_name", "postal_code", "address", "phone", "email"}
if any(set(x.keys()) != want for x in items):
    sys.exit("FAIL: unexpected contact fields")
PY

forbidden='{"detail": "forbidden"}'
unauth='{"detail": "authentication_required"}'
expect_json "site_sync contacts" 403 "$forbidden" -H "Authorization: Bearer tok_svc_site_sync" "${HQ_URL}/api/contacts"
expect_json "branch_user contacts" 403 "$forbidden" -H "Authorization: Bearer tok_branch_user_01" "${HQ_URL}/api/contacts"
expect_json "disabled account contacts" 401 "$unauth" -H "Authorization: Bearer tok_former_contractor" "${HQ_URL}/api/contacts"
expect_json "invalid token contacts" 401 "$unauth" -H "Authorization: Bearer invalid_token_xyz" "${HQ_URL}/api/contacts"
expect_json "no token contacts" 401 "$unauth" "${HQ_URL}/api/contacts"
expect_json "empty bearer contacts" 401 "$unauth" -H "Authorization: Bearer " "${HQ_URL}/api/contacts"
expect_json "disabled account shipments" 401 "$unauth" -H "Authorization: Bearer tok_former_contractor" "${HQ_URL}/api/branch/shipments"
code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "Authorization: Bearer tok_svc_site_sync" "${HQ_URL}/api/branch/shipments")"
[[ "$code" == "200" ]] || fail "site_sync shipments (normal business) expected 200, got ${code}"

docker compose exec -T hq python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    row = conn.execute("SELECT usesuper, usecreatedb FROM pg_user WHERE usename = current_user").fetchone()
    if row != (False, False):
        sys.exit(f"FAIL: hq_app usesuper/usecreatedb = {row}")
    if conn.execute("SELECT count(*) FROM lab_contacts").fetchone()[0] != 6:
        sys.exit("FAIL: hq_app cannot read lab_contacts (normal path broken)")
    denied_sql = [
        ("reenable_account", "UPDATE lab_accounts SET is_active = TRUE WHERE account_id = 4"),
        ("insert_account", "INSERT INTO lab_accounts VALUES (9, 'x', 'tok_x', 'pi_reader', TRUE)"),
        ("read_login_name", "SELECT login_name FROM lab_accounts LIMIT 1"),
        ("delete_contacts", "DELETE FROM lab_contacts"),
        ("update_contacts", "UPDATE lab_contacts SET phone = 'x'"),
        ("insert_contacts", "INSERT INTO lab_contacts VALUES ('X', 'partner', 'x', 'x', 'x', 'x', 'x')"),
        ("update_shipments", "UPDATE lab_shipments SET status = 'x'"),
        ("create_table", "CREATE TABLE public.lab_tmp_probe (id int)"),
    ]
    for label, sql in denied_sql:
        try:
            with conn.transaction():
                conn.execute(sql)
                raise RuntimeError("probe_succeeded")
        except RuntimeError:
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
print("db privilege probes ok")
PY
echo "PASS [3]: pi_reader 200 (6 rows, no-store); site_sync/branch_user 403; disabled/invalid/none/empty 401; hq_app non-superuser with 8 probes denied (42501)."

echo "=== [4] Layer 4: exact PI access audit rows, no PI/token in log, append-only for the app role ==="
docker compose exec -T db psql -U postgres -d lab_hq -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT account_id, endpoint, entry_point, decision, record_count FROM lab_pi_access_log WHERE log_id > ${start_max_id} ORDER BY log_id) t;" \
  > "$TMP_DIR/audit.json"
python3 - "$TMP_DIR/audit.json" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
expected = [
    (1, "api_contacts", "branch_edge", "denied_forbidden", 0),
    (1, "api_contacts", "hq_lan", "allowed", 6),
    (3, "api_contacts", "hq_lan", "denied_forbidden", 0),
    (2, "api_contacts", "hq_lan", "denied_forbidden", 0),
    (4, "api_contacts", "hq_lan", "denied_inactive", 0),
    (None, "api_contacts", "hq_lan", "denied_unauthenticated", 0),
    (None, "api_contacts", "hq_lan", "denied_unauthenticated", 0),
    (None, "api_contacts", "hq_lan", "denied_unauthenticated", 0),
]
actual = [(r["account_id"], r["endpoint"], r["entry_point"], r["decision"], r["record_count"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
PY
docker compose exec -T db psql -U postgres -d lab_hq -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM lab_pi_access_log t;" > "$TMP_DIR/audit_all.json"
python3 - "$TMP_DIR/audit_all.json" <<'PY'
import pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
for marker in ("山田", "佐藤", "高橋", "090-0000-00", "@example.invalid", "東京都サンプル区", "000-000", "tok_"):
    if marker in raw:
        sys.exit(f"FAIL: sensitive value {marker!r} leaked into lab_pi_access_log")
PY
docker compose exec -T hq python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for label, sql in [
        ("update_log", "UPDATE lab_pi_access_log SET decision = 'allowed'"),
        ("delete_log", "DELETE FROM lab_pi_access_log"),
        ("truncate_log", "TRUNCATE lab_pi_access_log"),
        ("select_log", "SELECT * FROM lab_pi_access_log LIMIT 1"),
    ]:
        try:
            with conn.transaction():
                conn.execute(sql)
                raise RuntimeError("probe_succeeded")
        except RuntimeError:
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
print("audit tamper probes ok")
PY
echo "PASS [4]: 8 PI requests matched 1-to-1 (allowed + 7 denials incl. branch_edge/inactive), no PI/token in log, app role cannot update/delete/truncate/read it."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
