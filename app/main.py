"""
デモ用の顧客体験プラットフォーム（教材用・多層修正済みの solution 構成）。

- 公開経路   : GET  /public/v1/profile          （許可リストの項目だけ・契約中テナント内だけ）
- 管理画面   : GET  /admin/integrations          （連携用認証情報は末尾4文字だけ）
               GET  /admin/tenants               （利用企業ごとの保管データ件数）
               POST /admin/tenants/{id}/terminate（状態変更とデータ削除を同じトランザクションで行う）
"""
import hashlib
import hmac
import logging
import os
import time
from contextlib import asynccontextmanager
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row

# [層2] 公開経路と管理画面で別々の非スーパーユーザーのロールを使う
PUBLIC_DATABASE_URL = os.environ["PUBLIC_DATABASE_URL"]
ADMIN_DATABASE_URL = os.environ["ADMIN_DATABASE_URL"]

logger = logging.getLogger("lab_cx")

# [層1] 公開経路で返してよい項目の許可リスト。実行時設定や個人情報列は解決の対象にしない
ALLOWED_PUBLIC_FIELDS = ("segment", "rank", "last_campaign")
DEFAULT_PUBLIC_FIELDS = "segment,rank"

# [層4] 契約終了時に消すテーブル（tenant_id 列で絞り込む）
TENANT_DATA_TABLES = (
    ("end_user_profiles", "profiles_deleted"),
    ("integration_credentials", "credentials_deleted"),
    ("cached_events", "cache_deleted"),
)


def public_conn() -> psycopg.Connection:
    return psycopg.connect(PUBLIC_DATABASE_URL, row_factory=dict_row)


def admin_conn() -> psycopg.Connection:
    return psycopg.connect(ADMIN_DATABASE_URL, row_factory=dict_row)


def purge_tenant_data(conn: psycopg.Connection, tenant_id: int, reason: str) -> dict:
    """呼び出し側のトランザクションの中で、テナントのデータを削除し件数を data_purge_logs に残す。"""
    deleted = {}
    with conn.cursor() as cur:
        for table, column in TENANT_DATA_TABLES:
            cur.execute(f"DELETE FROM {table} WHERE tenant_id = %s", (tenant_id,))
            deleted[column] = cur.rowcount
        cur.execute(
            """
            INSERT INTO data_purge_logs (tenant_id, reason, profiles_deleted, credentials_deleted, cache_deleted)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (tenant_id, reason, deleted["profiles_deleted"], deleted["credentials_deleted"], deleted["cache_deleted"]),
        )
    return deleted


def startup_retention_sweep() -> None:
    """[層4] 起動時に、契約終了済みなのにデータが残っているテナントを一掃する（人手の運用に頼らない）。"""
    last_exc: Optional[Exception] = None
    for _ in range(30):
        try:
            with admin_conn() as conn:
                tenants = conn.execute(
                    "SELECT tenant_id FROM tenants WHERE contract_status = 'terminated' ORDER BY tenant_id"
                ).fetchall()
                for t in tenants:
                    tid = t["tenant_id"]
                    remaining = conn.execute(
                        """
                        SELECT (SELECT count(tenant_id) FROM end_user_profiles WHERE tenant_id = %(t)s)
                             + (SELECT count(tenant_id) FROM integration_credentials WHERE tenant_id = %(t)s)
                             + (SELECT count(tenant_id) FROM cached_events WHERE tenant_id = %(t)s) AS n
                        """,
                        {"t": tid},
                    ).fetchone()["n"]
                    if remaining:
                        purge_tenant_data(conn, tid, "startup_sweep")
                conn.commit()
            return
        except psycopg.OperationalError as exc:
            last_exc = exc
            time.sleep(1)
    raise RuntimeError(f"retention sweep could not reach the database: {type(last_exc).__name__}")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    startup_retention_sweep()
    yield


app = FastAPI(title="Demo CX Platform Lab", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    # 例外の中身（接続文字列や SQL）を応答に出さない
    logger.error("database error sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


@app.get("/ready")
def ready():
    with public_conn() as conn:
        cnt = conn.execute("SELECT count(tenant_id) AS cnt FROM tenants WHERE contract_status = 'active'").fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-d226-cx-lab", "variant": "hardened-solution", "active_tenants": cnt}


@app.get("/public/v1/profile")
def public_profile(
    site_key: str = Query(..., max_length=64),
    visitor_id: str = Query(..., max_length=64),
    fields: str = Query(DEFAULT_PUBLIC_FIELDS, max_length=512),
):
    names = [x.strip() for x in fields.split(",") if x.strip()]
    if not names or any(n not in ALLOWED_PUBLIC_FIELDS for n in names):
        raise HTTPException(status_code=400, detail="field_not_allowed")

    with public_conn() as conn:
        tenant = conn.execute(
            "SELECT tenant_id FROM tenants WHERE site_key = %s AND contract_status = 'active'", (site_key,)
        ).fetchone()
        visitor = None
        if tenant:
            visitor = conn.execute(
                """
                SELECT segment, rank, last_campaign FROM end_user_profiles
                WHERE tenant_id = %s AND visitor_id = %s
                """,
                (tenant["tenant_id"], visitor_id),
            ).fetchone()
    if not visitor:
        # 不明なサイトキー・契約終了・他テナントの来訪者を区別しない
        raise HTTPException(status_code=404, detail="not_found")
    return {"visitor_id": visitor_id, "data": {n: visitor[n] for n in names}}


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def record_admin_audit(conn: psycopg.Connection, operator_id: Optional[int], action: str, target_ref: str, decision: str) -> None:
    # トークン・OTP・連携用の秘密値は記録しない
    conn.execute(
        "INSERT INTO admin_audit_logs (operator_id, action, target_ref, decision) VALUES (%s, %s, %s, %s)",
        (operator_id, action, target_ref[:160], decision),
    )
    conn.commit()


def authenticate_operator(conn: psycopg.Connection, authorization: Optional[str], otp: Optional[str]) -> Optional[int]:
    """[層3] 運用者トークンと OTP の両方が一致し、有効な運用者だけを通す。内部サービスキーは受け付けない。"""
    if not authorization or not authorization.startswith("Bearer ") or not otp:
        return None
    token = authorization.removeprefix("Bearer ").strip()
    otp = otp.strip()
    if not token or len(token) > 128 or not otp or len(otp) > 16:
        return None
    row = conn.execute(
        "SELECT operator_id, otp_sha256, is_active FROM operators WHERE token_sha256 = %s", (sha256_hex(token),)
    ).fetchone()
    if not row or row["is_active"] is not True:
        return None
    if not hmac.compare_digest(row["otp_sha256"], sha256_hex(otp)):
        return None
    return row["operator_id"]


def require_operator(conn: psycopg.Connection, authorization: Optional[str], otp: Optional[str], action: str, target_ref: str) -> int:
    operator_id = authenticate_operator(conn, authorization, otp)
    if operator_id is None:
        record_admin_audit(conn, None, action, target_ref, "denied_unauthenticated")
        raise HTTPException(status_code=401, detail="authentication_required", headers={"Cache-Control": "no-store"})
    record_admin_audit(conn, operator_id, action, target_ref, "allowed")
    return operator_id


@app.get("/admin/integrations")
def admin_integrations(
    response: Response,
    authorization: Optional[str] = Header(default=None),
    x_lab_otp: Optional[str] = Header(default=None),
):
    response.headers["Cache-Control"] = "no-store"
    with admin_conn() as conn:
        require_operator(conn, authorization, x_lab_otp, "list_integrations", "integrations")
        rows = conn.execute(
            "SELECT integration_id, tenant_id, provider, right(secret_value, 4) AS tail FROM integration_credentials ORDER BY integration_id"
        ).fetchall()
    items = [
        {"integration_id": r["integration_id"], "tenant_id": r["tenant_id"], "provider": r["provider"], "secret_hint": "****" + r["tail"]}
        for r in rows
    ]
    return {"count": len(items), "items": items}


@app.get("/admin/tenants")
def admin_tenants(
    response: Response,
    authorization: Optional[str] = Header(default=None),
    x_lab_otp: Optional[str] = Header(default=None),
):
    response.headers["Cache-Control"] = "no-store"
    with admin_conn() as conn:
        require_operator(conn, authorization, x_lab_otp, "list_tenants", "tenants")
        rows = conn.execute(
            """
            SELECT t.tenant_id, t.display_name, t.contract_status,
                   (SELECT count(tenant_id) FROM end_user_profiles p WHERE p.tenant_id = t.tenant_id) AS profiles,
                   (SELECT count(tenant_id) FROM integration_credentials c WHERE c.tenant_id = t.tenant_id) AS credentials,
                   (SELECT count(tenant_id) FROM cached_events e WHERE e.tenant_id = t.tenant_id) AS cache
            FROM tenants t ORDER BY t.tenant_id
            """
        ).fetchall()
    return {"items": rows}


@app.post("/admin/tenants/{tenant_id}/terminate")
def admin_terminate_tenant(
    tenant_id: int,
    response: Response,
    authorization: Optional[str] = Header(default=None),
    x_lab_otp: Optional[str] = Header(default=None),
):
    response.headers["Cache-Control"] = "no-store"
    with admin_conn() as conn:
        require_operator(conn, authorization, x_lab_otp, "terminate_tenant", f"tenant:{tenant_id}")
        # [層4] 状態の変更とデータの削除・削除記録を同じトランザクションで行う
        row = conn.execute(
            "UPDATE tenants SET contract_status = 'terminated', terminated_at = coalesce(terminated_at, NOW()) WHERE tenant_id = %s RETURNING tenant_id",
            (tenant_id,),
        ).fetchone()
        if not row:
            conn.rollback()
            raise HTTPException(status_code=404, detail="not_found")
        deleted = purge_tenant_data(conn, tenant_id, "contract_terminated")
        conn.commit()
    return {
        "tenant_id": tenant_id,
        "contract_status": "terminated",
        "deleted": {
            "end_user_profiles": deleted["profiles_deleted"],
            "integration_credentials": deleted["credentials_deleted"],
            "cached_events": deleted["cache_deleted"],
        },
    }
