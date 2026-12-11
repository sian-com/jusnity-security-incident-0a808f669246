-- 教材用の架空データのみ。実在の企業・個人・認証情報とは関係ありません。
-- 想定：複数の利用企業（テナント）の来訪者データを預かるデモ用の顧客体験プラットフォーム。

-- 脆弱な初期設定：公開経路と管理画面の両方が、同じ SUPERUSER の接続用ロールを共有している
CREATE ROLE lab_platform LOGIN SUPERUSER PASSWORD 'lab_platform_demo_pass';

CREATE TABLE tenants (
    tenant_id INTEGER PRIMARY KEY,
    display_name TEXT NOT NULL,
    site_key TEXT NOT NULL UNIQUE,
    contract_status TEXT NOT NULL CHECK (contract_status IN ('active', 'terminated')),
    terminated_at TIMESTAMPTZ
);

INSERT INTO tenants (tenant_id, display_name, site_key, contract_status, terminated_at) VALUES
    (1, 'デモ通販サンプルA', 'pk_demo_alpha', 'active', NULL),
    (2, 'デモ旅行サンプルB', 'pk_demo_bravo', 'active', NULL),
    -- 契約終了から5か月以上たつのに、来訪者データ・連携用認証情報・キャッシュが残っている
    (3, 'デモ家電サンプルC', 'pk_demo_charlie', 'terminated', '2026-06-30T23:59:59+09:00');

-- エンドユーザー（利用企業のサイトの来訪者）の解析データ
CREATE TABLE end_user_profiles (
    profile_id SERIAL PRIMARY KEY,
    tenant_id INTEGER NOT NULL REFERENCES tenants(tenant_id),
    visitor_id TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT NOT NULL,
    address TEXT NOT NULL,
    segment TEXT NOT NULL,
    rank TEXT NOT NULL,
    last_campaign TEXT NOT NULL
);

INSERT INTO end_user_profiles (tenant_id, visitor_id, full_name, email, phone, address, segment, rank, last_campaign) VALUES
    (1, 'v-1001', '山田 太郎', 'taro.yamada@example.invalid', '090-0000-0011', '東京都サンプル区1-1-1', 'loyal', 'gold', 'winter_sale'),
    (1, 'v-1002', '佐藤 花子', 'hanako.sato@example.invalid', '090-0000-0012', '東京都サンプル区2-2-2', 'new', 'bronze', 'welcome_mail'),
    (2, 'v-2001', '鈴木 一郎', 'ichiro.suzuki@example.invalid', '090-0000-0021', '東京都サンプル区3-3-3', 'churn_risk', 'silver', 'spring_trip'),
    (3, 'v-3001', '高橋 次郎', 'jiro.takahashi@example.invalid', '090-0000-0031', '東京都サンプル区4-4-4', 'dormant', 'silver', 'appliance_fair'),
    (3, 'v-3002', '田中 三郎', 'saburo.tanaka@example.invalid', '090-0000-0032', '東京都サンプル区5-5-5', 'loyal', 'gold', 'appliance_fair');

-- 外部サービス（メール配信・広告連携など）との連携に使う認証情報
CREATE TABLE integration_credentials (
    integration_id INTEGER PRIMARY KEY,
    tenant_id INTEGER NOT NULL REFERENCES tenants(tenant_id),
    provider TEXT NOT NULL,
    secret_value TEXT NOT NULL
);

INSERT INTO integration_credentials (integration_id, tenant_id, provider, secret_value) VALUES
    (401, 1, 'mail_delivery', 'sk_demo_alpha_mail_7f3a9c21'),
    (402, 2, 'mail_delivery', 'sk_demo_bravo_mail_51be0d44'),
    (403, 2, 'ad_audience', 'sk_demo_bravo_ads_9a0e77f1'),
    (404, 3, 'mail_delivery', 'sk_demo_charlie_mail_c0ffee99');

-- 来訪者の行動をすぐ返すためのキャッシュ（教材ではテーブルで表現）
CREATE TABLE cached_events (
    cache_id SERIAL PRIMARY KEY,
    tenant_id INTEGER NOT NULL REFERENCES tenants(tenant_id),
    visitor_id TEXT NOT NULL,
    payload TEXT NOT NULL
);

INSERT INTO cached_events (tenant_id, visitor_id, payload) VALUES
    (1, 'v-1001', '{"event":"cart_view","email":"taro.yamada@example.invalid"}'),
    (2, 'v-2001', '{"event":"booking_start","phone":"090-0000-0021"}'),
    (3, 'v-3001', '{"event":"wishlist_add","email":"jiro.takahashi@example.invalid"}');

-- 管理画面の運用者。token と OTP（ワンタイムコードの代用品）は SHA-256 のみ保存する
--   有効な運用者  : token = tok_operator_demo_01 / otp = 424242
--   無効化済み    : token = tok_operator_demo_02 / otp = 135790
CREATE TABLE operators (
    operator_id INTEGER PRIMARY KEY,
    display_name TEXT NOT NULL,
    token_sha256 TEXT NOT NULL UNIQUE,
    otp_sha256 TEXT NOT NULL,
    is_active BOOLEAN NOT NULL
);

INSERT INTO operators (operator_id, display_name, token_sha256, otp_sha256, is_active) VALUES
    (1, '運用担当（デモ）', encode(sha256('tok_operator_demo_01'::bytea), 'hex'), encode(sha256('424242'::bytea), 'hex'), TRUE),
    (2, '退職済み運用担当（デモ）', encode(sha256('tok_operator_demo_02'::bytea), 'hex'), encode(sha256('135790'::bytea), 'hex'), FALSE);

-- 管理画面の操作記録（main では何も書き込まれない）
CREATE TABLE admin_audit_logs (
    log_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    operator_id INTEGER,
    action TEXT NOT NULL CHECK (char_length(action) BETWEEN 1 AND 64),
    target_ref TEXT NOT NULL CHECK (char_length(target_ref) BETWEEN 1 AND 160),
    decision TEXT NOT NULL CHECK (decision IN ('allowed', 'denied_unauthenticated'))
);

-- 契約終了に伴うデータ削除の記録（main では何も書き込まれない）
CREATE TABLE data_purge_logs (
    purge_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    tenant_id INTEGER NOT NULL,
    reason TEXT NOT NULL CHECK (reason IN ('startup_sweep', 'contract_terminated')),
    profiles_deleted INTEGER NOT NULL CHECK (profiles_deleted >= 0),
    credentials_deleted INTEGER NOT NULL CHECK (credentials_deleted >= 0),
    cache_deleted INTEGER NOT NULL CHECK (cache_deleted >= 0)
);
