#!/usr/bin/env bash
# solution（多層修正済み）の4層を独立に検証する。1層でも修正を戻すと失敗する。
# 状態を変更する（tenant 2 の契約終了）ため、再実行は docker compose down -v && docker compose up -d --build の後に行う。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-25160}"
DB_PORT="${LAB_DB_PORT:-25161}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-d226-cx-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-d226-cx-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

psql_root() {
  docker compose exec -T db psql -U postgres -d lab_cx -v ON_ERROR_STOP=1 -t -A -F '|' -c "$1"
}

t2_status="$(psql_root "SELECT contract_status FROM tenants WHERE tenant_id = 2;")"
if [[ "$t2_status" != "active" ]]; then
  echo "ERROR: tenant 2 is '${t2_status}' (state changed by a previous run). Run: docker compose down -v && docker compose up -d --build" >&2
  exit 1
fi
start_audit_id="$(psql_root "SELECT coalesce(max(log_id), 0) FROM admin_audit_logs;")"

echo "=== [1] Layer public_path: allow-listed fields only, no runtime/PII resolution, tenant-scoped lookup ==="
# 層1を単独で確かめるため、データを残したまま契約終了にしたテナント（tenant 4）を起動後に足す。
# 起動時の一掃（層4）より後に足すので、404 になるかどうかは公開経路の「契約中のみ」の判定だけで決まる。
psql_root "INSERT INTO tenants (tenant_id, display_name, site_key, contract_status, terminated_at)
             VALUES (4, 'デモ書店サンプルD', 'pk_demo_delta', 'terminated', '2026-09-30T23:59:59+09:00');
           INSERT INTO end_user_profiles (tenant_id, visitor_id, full_name, email, phone, address, segment, rank, last_campaign)
             VALUES (4, 'v-4001', '伊藤 四郎', 'shiro.ito@example.invalid', '090-0000-0041', '東京都サンプル区6-6-6', 'loyal', 'gold', 'book_fair');" >/dev/null
expect_seed="$(psql_root "SELECT contract_status, (SELECT count(*) FROM end_user_profiles WHERE tenant_id = 4) FROM tenants WHERE tenant_id = 4;")"
if [[ "$expect_seed" != "terminated|1" ]]; then
  echo "ERROR: could not seed terminated tenant 4 with retained data (got '${expect_seed}')" >&2
  exit 1
fi
python3 - <<'PY'
import json, os, sys, urllib.error, urllib.parse, urllib.request

BASE = os.environ["BASE_URL"]
SECRET_MARKERS = (
    "postgresql://", "lab_public_reader_demo_pass", "lab_admin_app_demo_pass", "lab_platform_demo_pass",
    "svc_demo_internal_key_7d1c", "sk_demo_", "demo_pg_root_pass",
    "山田 太郎", "taro.yamada@example.invalid", "090-0000-0011", "東京都サンプル区", "pk_demo_alpha",
)

def get(path, params=None):
    url = BASE + path + ("?" + urllib.parse.urlencode(params) if params is not None else "")
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")

def profile(site_key, visitor_id, fields=None):
    p = {"site_key": site_key, "visitor_id": visitor_id}
    if fields is not None:
        p["fields"] = fields
    return get("/public/v1/profile", p)

# 正常系
for fields, want in (
    ("segment,rank", {"segment": "loyal", "rank": "gold"}),
    (None, {"segment": "loyal", "rank": "gold"}),
    ("last_campaign", {"last_campaign": "winter_sale"}),
):
    st, body = profile("pk_demo_alpha", "v-1001", fields)
    if st != 200 or json.loads(body) != {"visitor_id": "v-1001", "data": want}:
        sys.exit(f"FAIL: normal lookup fields={fields!r} -> {st} {body}")
st, body = profile("pk_demo_alpha", "v-1002", "segment,rank,last_campaign")
if st != 200 or json.loads(body)["data"] != {"segment": "new", "rank": "bronze", "last_campaign": "welcome_mail"}:
    sys.exit(f"FAIL: normal lookup v-1002 -> {st} {body}")

# 許可リスト外の項目（実行時設定・個人情報・テナント行・混在・空）は 400 で拒否し、秘密値を一切含めない
bad_fields = [
    "runtime", "runtime.database_url", "runtime.admin_database_url", "runtime.service_key",
    "full_name", "email", "phone", "address", "visitor.email", "visitor", "tenant", "tenant.site_key",
    "segment,email", "segment,runtime.service_key", "__class__", "visitor_id", "tenant_id", ",", "",
]
for f in bad_fields:
    st, body = profile("pk_demo_alpha", "v-1001", f)
    if st != 400 or json.loads(body) != {"detail": "field_not_allowed"}:
        sys.exit(f"FAIL: fields={f!r} expected 400 field_not_allowed, got {st} {body}")
    leaked = [m for m in SECRET_MARKERS if m in body]
    if leaked:
        sys.exit(f"FAIL: fields={f!r} leaked {leaked}")

# 他テナントの来訪者・不明なサイトキー・契約終了テナント（データが残っている tenant 4 を含む）は同じ 404 本文
for sk, vid in (("pk_demo_bravo", "v-1001"), ("pk_demo_alpha", "v-2001"), ("pk_unknown", "v-1001"),
                ("pk_demo_charlie", "v-3001"), ("pk_demo_delta", "v-4001"), ("pk_demo_alpha", "v-9999")):
    st, body = profile(sk, vid, "segment,rank")
    if st != 404 or json.loads(body) != {"detail": "not_found"}:
        sys.exit(f"FAIL: site_key={sk} visitor={vid} expected 404 not_found, got {st} {body}")

# 内部情報を出しうる自動生成ドキュメントは無効
for path in ("/openapi.json", "/docs", "/redoc"):
    st, _ = get(path)
    if st != 404:
        sys.exit(f"FAIL: {path} expected 404, got {st}")
print("PASS [1]: 4 normal lookups, 19 disallowed field specs -> 400 without leakage, 6 cross-tenant/unknown/terminated -> 404 "
      "(incl. terminated tenant 4 whose data is still stored), docs disabled.")
PY
psql_root "DELETE FROM end_user_profiles WHERE tenant_id = 4; DELETE FROM tenants WHERE tenant_id = 4;" >/dev/null

echo "=== [2] Layer cred_scope: separated non-superuser roles, column-level least privilege, DB not published ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
if [[ -z "$api_cid" || -z "$db_cid" || -z "$gw_cid" ]]; then
  echo "FAIL: expected api/db/gateway containers to be running" >&2
  exit 1
fi
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" "$DB_PORT" <<'PY'
import json, socket, subprocess, sys

api_cid, db_cid, gw_cid, port, db_port = sys.argv[1:6]

def inspect(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))

for name, cid in (("api", api_cid), ("db", db_cid)):
    p = inspect(cid, "{{json .NetworkSettings.Ports}}") or {}
    if any(v for v in p.values()):
        sys.exit(f"FAIL: {name} publishes host ports: {p}")
gp = inspect(gw_cid, "{{json .NetworkSettings.Ports}}") or {}
bound = [(k, b) for k, v in gp.items() if v for b in v]
if len(bound) != 1 or bound[0][0] != "8080/tcp" or bound[0][1].get("HostIp") != "127.0.0.1" or bound[0][1].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding is not exactly 127.0.0.1:{port}->8080: {gp}")

nets = inspect(db_cid, "{{json .NetworkSettings.Networks}}") or {}
if not nets:
    sys.exit("FAIL: db has no networks")
for n in nets:
    internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", n], text=True).strip()
    if internal != "true":
        sys.exit(f"FAIL: db is attached to non-internal network {n}")

s = socket.socket()
s.settimeout(2)
try:
    s.connect(("127.0.0.1", int(db_port)))
    sys.exit(f"FAIL: something accepts connections on DB port {db_port}")
except ConnectionRefusedError:
    pass
except OSError as e:
    sys.exit(f"FAIL: unexpected socket error on {db_port}: {e}")
finally:
    s.close()
print("PASS [2a]: api/db publish no host ports, gateway only 127.0.0.1:%s, db only on internal networks, DB port %s refused." % (port, db_port))
PY

pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 runs as root (uid=${pid1_uid})" >&2
  exit 1
fi

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg

def probe(dsn, label, denied, allowed):
    with psycopg.connect(dsn, autocommit=True) as conn:
        user, sup = conn.execute("SELECT current_user, rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()
        if sup is not False:
            sys.exit(f"FAIL: {label} role {user} is superuser")
        for name, sql in denied:
            try:
                conn.execute("BEGIN READ WRITE")
                conn.execute(sql)
                conn.execute("ROLLBACK")
                sys.exit(f"FAIL: {label} {name} unexpectedly succeeded")
            except psycopg.Error as exc:
                try:
                    conn.execute("ROLLBACK")
                except psycopg.Error:
                    pass
                if exc.sqlstate != "42501":
                    sys.exit(f"FAIL: {label} {name} failed with sqlstate={exc.sqlstate} (expected 42501)")
        for name, sql, want in allowed:
            got = conn.execute(sql).fetchone()
            if tuple(got) != want:
                sys.exit(f"FAIL: {label} {name} returned {got}, expected {want}")
    return user

pub_user = probe(
    os.environ["PUBLIC_DATABASE_URL"], "public",
    [
        ("secret", "SELECT secret_value FROM integration_credentials LIMIT 1"),
        ("cred_any", "SELECT provider FROM integration_credentials LIMIT 1"),
        ("email", "SELECT email FROM end_user_profiles LIMIT 1"),
        ("full_name", "SELECT full_name FROM end_user_profiles LIMIT 1"),
        ("phone", "SELECT phone FROM end_user_profiles LIMIT 1"),
        ("address", "SELECT address FROM end_user_profiles LIMIT 1"),
        ("cache", "SELECT payload FROM cached_events LIMIT 1"),
        ("operators", "SELECT token_sha256 FROM operators LIMIT 1"),
        ("tenant_name", "SELECT display_name FROM tenants LIMIT 1"),
        ("hint_view", "SELECT secret_hint FROM integration_credential_hints LIMIT 1"),
        ("delete_profiles", "DELETE FROM end_user_profiles WHERE tenant_id = 1"),
        ("update_tenant", "UPDATE tenants SET contract_status = 'terminated' WHERE tenant_id = 1"),
        ("insert_audit", "INSERT INTO admin_audit_logs (action, target_ref, decision) VALUES ('x', 'x', 'allowed')"),
        ("read_purge", "SELECT tenant_id FROM data_purge_logs LIMIT 1"),
        ("create_table", "CREATE TABLE lab_probe_public (x int)"),
    ],
    [("public_fields", "SELECT segment, rank FROM end_user_profiles WHERE tenant_id = 1 AND visitor_id = 'v-1001'", ("loyal", "gold"))],
)
adm_user = probe(
    os.environ["ADMIN_DATABASE_URL"], "admin",
    [
        ("secret_plain", "SELECT secret_value FROM integration_credentials LIMIT 1"),
        ("email", "SELECT email FROM end_user_profiles LIMIT 1"),
        ("cache_payload", "SELECT payload FROM cached_events LIMIT 1"),
        ("delete_tenants", "DELETE FROM tenants WHERE tenant_id = 1"),
        ("read_audit", "SELECT * FROM admin_audit_logs LIMIT 1"),
        ("update_audit", "UPDATE admin_audit_logs SET decision = 'allowed'"),
        ("delete_audit", "DELETE FROM admin_audit_logs"),
        ("read_purge", "SELECT * FROM data_purge_logs LIMIT 1"),
        ("delete_purge", "DELETE FROM data_purge_logs"),
        ("create_table", "CREATE TABLE lab_probe_admin (x int)"),
    ],
    [("operator_lookup", "SELECT count(operator_id) FROM operators WHERE is_active", (1,)),
     ("masked_view", "SELECT secret_hint FROM integration_credential_hints WHERE integration_id = 401", ("****9c21",))],
)
if pub_user == adm_user:
    sys.exit(f"FAIL: public path and admin share the same DB role {pub_user}")
for k in ("LAB_SERVICE_KEY",):
    if os.environ.get(k):
        sys.exit(f"FAIL: api still carries {k}")
print(f"PASS [2b]: PID 1 non-root; roles {pub_user} / {adm_user} are separate non-superusers; 25 out-of-scope operations (incl. admin reading plaintext secret_value) denied with 42501.")
PY

echo "=== [3] Layer admin_gate: operator token + OTP required, no service key, masked secrets, audited ==="
python3 - <<'PY'
import json, os, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]

def call(path, headers, method="GET"):
    req = urllib.request.Request(BASE + path, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8"), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8"), {k.lower(): v for k, v in e.headers.items()}

SVC = {"X-Lab-Service-Key": "svc_demo_internal_key_7d1c"}
TOK = {"Authorization": "Bearer tok_operator_demo_01"}
OTP = {"X-Lab-OTP": "424242"}
denied_cases = [
    ("service_key_only", "/admin/integrations", SVC, "GET"),
    ("token_without_otp", "/admin/integrations", TOK, "GET"),
    ("token_wrong_otp", "/admin/integrations", {**TOK, "X-Lab-OTP": "000000"}, "GET"),
    ("otp_only", "/admin/integrations", OTP, "GET"),
    ("disabled_operator", "/admin/integrations", {"Authorization": "Bearer tok_operator_demo_02", "X-Lab-OTP": "135790"}, "GET"),
    ("service_key_with_otp", "/admin/integrations", {**SVC, **OTP}, "GET"),
]
for name, path, hdr, method in denied_cases:
    st, body, h = call(path, hdr, method)
    if st != 401 or json.loads(body) != {"detail": "authentication_required"} or "sk_demo_" in body:
        sys.exit(f"FAIL: {name} expected 401 authentication_required, got {st} {body}")
    if "no-store" not in h.get("cache-control", ""):
        sys.exit(f"FAIL: {name} 401 response lacks Cache-Control: no-store")

st, body, h = call("/admin/integrations", {**TOK, **OTP})
if st != 200 or "no-store" not in h.get("cache-control", ""):
    sys.exit(f"FAIL: legitimate operator expected 200 + no-store, got {st} {h.get('cache-control')}")
if "sk_demo_" in body or "secret_value" in body:
    sys.exit("FAIL: integration secrets returned in plaintext")
items = json.loads(body)["items"]
by_id = {x["integration_id"]: x for x in items}
want = {401: (1, "mail_delivery", "****9c21"), 402: (2, "mail_delivery", "****0d44"), 403: (2, "ad_audience", "****77f1")}
for iid, (tid, prov, hint) in want.items():
    x = by_id.get(iid)
    if not x or set(x) != {"integration_id", "tenant_id", "provider", "secret_hint"} or (x["tenant_id"], x["provider"], x["secret_hint"]) != (tid, prov, hint):
        sys.exit(f"FAIL: integration {iid} expected masked {(tid, prov, hint)}, got {x}")

st, body, h = call("/admin/tenants", {**TOK, **OTP})
if st != 200 or not any(t.get("tenant_id") == 1 for t in json.loads(body)["items"]):
    sys.exit(f"FAIL: legitimate operator tenant list expected 200, got {st}")

st, body, h = call("/admin/tenants/1/terminate", SVC, "POST")
if st != 401:
    sys.exit(f"FAIL: terminate with leaked service key expected 401, got {st}")
print("PASS [3a]: 6 single-factor/disabled/key-based attempts -> 401 no-store; operator+OTP -> 200 with masked secrets only.")
PY
t1_status="$(psql_root "SELECT contract_status FROM tenants WHERE tenant_id = 1;")"
if [[ "$t1_status" != "active" ]]; then
  echo "FAIL: tenant 1 changed to '${t1_status}' after an unauthenticated terminate attempt" >&2
  exit 1
fi
psql_root "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT operator_id, action, target_ref, decision FROM admin_audit_logs WHERE log_id > ${start_audit_id} ORDER BY log_id) t;" > "$TMP_DIR/audit.json"
python3 - "$TMP_DIR/audit.json" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
actual = [(r["operator_id"], r["action"], r["target_ref"], r["decision"]) for r in json.loads(raw)]
D = (None, "list_integrations", "integrations", "denied_unauthenticated")
expected = [D, D, D, D, D, D,
            (1, "list_integrations", "integrations", "allowed"),
            (1, "list_tenants", "tenants", "allowed"),
            (None, "terminate_tenant", "tenant:1", "denied_unauthenticated")]
if actual != expected:
    sys.exit(f"FAIL: admin audit rows mismatch\nexpected: {expected}\nactual:   {actual}")
for secret in ("tok_operator", "svc_demo", "sk_demo_", "424242", "135790", "000000"):
    if secret in raw:
        sys.exit(f"FAIL: secret '{secret}' leaked into admin_audit_logs")
print(f"PASS [3b]: {len(actual)} admin requests matched 1-to-1 in admin_audit_logs (allowed + denied) with no tokens/OTP/secrets.")
PY

echo "=== [4] Layer retention: terminated tenant data purged at startup and in the same transaction as termination ==="
counts() {
  psql_root "SELECT (SELECT count(*) FROM end_user_profiles WHERE tenant_id=$1), (SELECT count(*) FROM integration_credentials WHERE tenant_id=$1), (SELECT count(*) FROM cached_events WHERE tenant_id=$1);"
}
expect_eq() {
  if [[ "$1" != "$2" ]]; then
    echo "FAIL: $3 expected '$2', got '$1'" >&2
    exit 1
  fi
}
expect_eq "$(counts 3)" "0|0|0" "tenant 3 (terminated before boot) remaining profiles|credentials|cache"
expect_eq "$(psql_root "SELECT contract_status FROM tenants WHERE tenant_id = 3;")" "terminated" "tenant 3 status"
expect_eq "$(psql_root "SELECT count(*), coalesce(string_agg(reason||':'||profiles_deleted||':'||credentials_deleted||':'||cache_deleted, ','), '') FROM data_purge_logs WHERE tenant_id = 3;")" "1|startup_sweep:2:1:1" "tenant 3 purge log"
expect_eq "$(counts 1)" "2|1|1" "tenant 1 (active) data before termination test"
expect_eq "$(counts 2)" "1|2|1" "tenant 2 (active) data before termination"

st_term="$(curl -s -m 5 -o "$TMP_DIR/term.json" -w '%{http_code}' -X POST \
  -H "Authorization: Bearer tok_operator_demo_01" -H "X-Lab-OTP: 424242" "${BASE_URL}/admin/tenants/2/terminate")"
expect_eq "$st_term" "200" "terminate tenant 2 status"
python3 - "$TMP_DIR/term.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
want = {"tenant_id": 2, "contract_status": "terminated", "deleted": {"end_user_profiles": 1, "integration_credentials": 2, "cached_events": 1}}
if d != want:
    sys.exit(f"FAIL: terminate response {d} != {want}")
PY
expect_eq "$(counts 2)" "0|0|0" "tenant 2 data after termination"
expect_eq "$(psql_root "SELECT contract_status, terminated_at IS NOT NULL FROM tenants WHERE tenant_id = 2;")" "terminated|t" "tenant 2 status after termination"
expect_eq "$(psql_root "SELECT count(*), coalesce(string_agg(reason||':'||profiles_deleted||':'||credentials_deleted||':'||cache_deleted, ','), '') FROM data_purge_logs WHERE tenant_id = 2;")" "1|contract_terminated:1:2:1" "tenant 2 purge log"
# 状態変更と削除記録が同じトランザクションなら、NOW()（トランザクション開始時刻）が一致する
expect_eq "$(psql_root "SELECT t.terminated_at = l.occurred_at FROM tenants t JOIN data_purge_logs l ON l.tenant_id = t.tenant_id WHERE t.tenant_id = 2;")" "t" "tenant 2 terminated_at equals purge log time (same transaction)"
expect_eq "$(counts 1)" "2|1|1" "tenant 1 (active) data must be kept"
expect_eq "$(psql_root "SELECT contract_status FROM tenants WHERE tenant_id = 1;")" "active" "tenant 1 status"

st_missing="$(curl -s -m 5 -o "$TMP_DIR/missing.json" -w '%{http_code}' -X POST \
  -H "Authorization: Bearer tok_operator_demo_01" -H "X-Lab-OTP: 424242" "${BASE_URL}/admin/tenants/999/terminate")"
expect_eq "$st_missing" "404" "terminate unknown tenant 999"
expect_eq "$(psql_root "SELECT count(*) FROM data_purge_logs WHERE tenant_id = 999;")" "0" "purge log for unknown tenant"

st_t1="$(curl -s -G -m 5 -o "$TMP_DIR/t1.json" -w '%{http_code}' "${BASE_URL}/public/v1/profile" --data-urlencode site_key=pk_demo_alpha --data-urlencode visitor_id=v-1001)"
st_t2="$(curl -s -G -m 5 -o /dev/null -w '%{http_code}' "${BASE_URL}/public/v1/profile" --data-urlencode site_key=pk_demo_bravo --data-urlencode visitor_id=v-2001)"
expect_eq "$st_t1" "200" "public lookup for active tenant 1 after termination of tenant 2"
expect_eq "$st_t2" "404" "public lookup for terminated tenant 2"
echo "PASS [4]: startup sweep purged tenant 3 (2|1|1), termination of tenant 2 purged 1|2|1 and logged it in the same transaction, tenant 1 kept intact."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
