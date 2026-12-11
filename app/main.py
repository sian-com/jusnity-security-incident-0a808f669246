"""
デモ用の顧客体験プラットフォーム（教材用・意図的に脆弱な main 構成）。

- 公開経路   : GET  /public/v1/profile          （利用企業のサイトに埋め込んだ部品が来訪者の属性を取りに来る想定）
- 管理画面   : GET  /admin/integrations          （外部サービス連携用の認証情報の一覧）
               GET  /admin/tenants               （利用企業ごとの保管データ件数）
               POST /admin/tenants/{id}/terminate（契約終了の処理）
"""
import hashlib
import hmac
import os
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Query
from psycopg.rows import dict_row

PUBLIC_DATABASE_URL = os.environ["PUBLIC_DATABASE_URL"]
ADMIN_DATABASE_URL = os.environ["ADMIN_DATABASE_URL"]
SERVICE_KEY = os.environ.get("LAB_SERVICE_KEY", "")

app = FastAPI(title="Demo CX Platform Lab")

# 公開経路の内部処理が「項目名の解決」に使う実行時コンテキスト。
# 設定値（接続用の認証情報・内部サービスキー）まで同じ辞書にまとめて持っている。
RUNTIME_CONTEXT = {
    "build": "demo-2026.11",
    "database_url": PUBLIC_DATABASE_URL,
    "admin_database_url": ADMIN_DATABASE_URL,
    "service_key": SERVICE_KEY,
}


def public_conn() -> psycopg.Connection:
    return psycopg.connect(PUBLIC_DATABASE_URL, row_factory=dict_row)


def admin_conn() -> psycopg.Connection:
    return psycopg.connect(ADMIN_DATABASE_URL, row_factory=dict_row)


def resolve_path(ctx: dict, path: str):
    """'visitor.segment' や 'runtime.database_url' のようなドット区切りの項目名を辞書から引く。"""
    cur = ctx
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


@app.get("/ready")
def ready():
    with public_conn() as conn:
        cnt = conn.execute("SELECT count(*) AS cnt FROM tenants").fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-d226-cx-lab", "variant": "vulnerable-main", "tenants_seeded": cnt}


@app.get("/public/v1/profile")
def public_profile(
    site_key: str = Query(..., max_length=64),
    visitor_id: str = Query(..., max_length=64),
    fields: str = Query("segment,rank", max_length=512),
):
    with public_conn() as conn:
        tenant = conn.execute("SELECT * FROM tenants WHERE site_key = %s", (site_key,)).fetchone()
        if not tenant:
            raise HTTPException(status_code=404, detail="unknown_site_key")
        # テナントで絞り込まずに来訪者を引いている（契約状態も見ていない）
        visitor = conn.execute("SELECT * FROM end_user_profiles WHERE visitor_id = %s", (visitor_id,)).fetchone()
        if not visitor:
            raise HTTPException(status_code=404, detail="visitor_not_found")

    # 呼び出し側が指定した項目名を、そのまま内部コンテキストに対して解決している
    ctx = {"visitor": visitor, "tenant": tenant, "runtime": RUNTIME_CONTEXT}
    data = {}
    for raw in fields.split(","):
        name = raw.strip()
        if not name:
            continue
        path = name if ("." in name or name in ctx) else f"visitor.{name}"
        data[name] = resolve_path(ctx, path)
    return {"visitor_id": visitor_id, "data": data}


def admin_actor(conn: psycopg.Connection, authorization: Optional[str], service_key: Optional[str]) -> Optional[dict]:
    # 単一の要素だけで管理画面に入れる：
    #   ・内部サービスキー（公開経路の内部処理と同じ設定から読める値）
    #   ・運用者トークン（X-Lab-OTP は受け取っているが確認していない。無効化済みかどうかも見ていない）
    if service_key and SERVICE_KEY and hmac.compare_digest(service_key, SERVICE_KEY):
        return {"operator_id": None, "via": "service_key"}
    if authorization and authorization.startswith("Bearer "):
        token = authorization.removeprefix("Bearer ").strip()
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        row = conn.execute("SELECT operator_id FROM operators WHERE token_sha256 = %s", (digest,)).fetchone()
        if row:
            return {"operator_id": row["operator_id"], "via": "operator_token"}
    return None


@app.get("/admin/integrations")
def admin_integrations(
    authorization: Optional[str] = Header(default=None),
    x_lab_service_key: Optional[str] = Header(default=None),
    x_lab_otp: Optional[str] = Header(default=None),
):
    with admin_conn() as conn:
        if not admin_actor(conn, authorization, x_lab_service_key):
            raise HTTPException(status_code=401, detail="authentication_required")
        rows = conn.execute(
            "SELECT integration_id, tenant_id, provider, secret_value FROM integration_credentials ORDER BY integration_id"
        ).fetchall()
    # 連携用の認証情報を平文のまま返している。操作の記録も残していない
    return {"count": len(rows), "items": rows}


@app.get("/admin/tenants")
def admin_tenants(
    authorization: Optional[str] = Header(default=None),
    x_lab_service_key: Optional[str] = Header(default=None),
    x_lab_otp: Optional[str] = Header(default=None),
):
    with admin_conn() as conn:
        if not admin_actor(conn, authorization, x_lab_service_key):
            raise HTTPException(status_code=401, detail="authentication_required")
        rows = conn.execute(
            """
            SELECT t.tenant_id, t.display_name, t.contract_status,
                   (SELECT count(*) FROM end_user_profiles p WHERE p.tenant_id = t.tenant_id) AS profiles,
                   (SELECT count(*) FROM integration_credentials c WHERE c.tenant_id = t.tenant_id) AS credentials,
                   (SELECT count(*) FROM cached_events e WHERE e.tenant_id = t.tenant_id) AS cache
            FROM tenants t ORDER BY t.tenant_id
            """
        ).fetchall()
    return {"items": rows}


@app.post("/admin/tenants/{tenant_id}/terminate")
def admin_terminate_tenant(
    tenant_id: int,
    authorization: Optional[str] = Header(default=None),
    x_lab_service_key: Optional[str] = Header(default=None),
    x_lab_otp: Optional[str] = Header(default=None),
):
    with admin_conn() as conn:
        if not admin_actor(conn, authorization, x_lab_service_key):
            raise HTTPException(status_code=401, detail="authentication_required")
        row = conn.execute(
            "UPDATE tenants SET contract_status = 'terminated', terminated_at = NOW() WHERE tenant_id = %s RETURNING tenant_id",
            (tenant_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="not_found")
        conn.commit()
    # 契約状態を変えるだけ。データの削除は「運用手順書に従って担当者が手作業で行う」前提になっている
    return {"tenant_id": tenant_id, "contract_status": "terminated", "note": "data deletion is a manual runbook step"}
