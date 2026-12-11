-- 教材用の架空データベース（本社サーバー役）。実在の組織・個人とは関係ありません。

-- 層3（solution）：アプリ接続ロールは非スーパーユーザー。権限はファイル末尾で業務に要る分だけ与える
CREATE ROLE hq_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD 'hq_app_demo_pass';

-- 本社サーバーにある「取引先・従業員などの個人情報」（架空。項目は氏名・郵便番号・住所・電話番号・メールアドレスの5つ）
CREATE TABLE lab_contacts (
    contact_code  TEXT PRIMARY KEY,
    category      TEXT NOT NULL CHECK (category IN ('partner', 'employee')),
    full_name     TEXT NOT NULL,
    postal_code   TEXT NOT NULL,
    address       TEXT NOT NULL,
    phone         TEXT NOT NULL,
    email         TEXT NOT NULL
);

INSERT INTO lab_contacts VALUES
('PC-001', 'partner',  '山田 太郎', '000-0001', '東京都サンプル区サンプル町1-1', '090-0000-0011', 'taro.yamada@example.invalid'),
('PC-002', 'partner',  '佐藤 花子', '000-0002', '東京都サンプル区サンプル町2-2', '090-0000-0012', 'hanako.sato@example.invalid'),
('PC-003', 'partner',  '鈴木 一郎', '000-0003', '東京都サンプル区サンプル町3-3', '090-0000-0013', 'ichiro.suzuki@example.invalid'),
('EM-001', 'employee', '高橋 次郎', '000-0004', '東京都サンプル区サンプル町4-4', '090-0000-0014', 'jiro.takahashi@example.invalid'),
('EM-002', 'employee', '田中 美咲', '000-0005', '東京都サンプル区サンプル町5-5', '090-0000-0015', 'misaki.tanaka@example.invalid'),
('EM-003', 'employee', '伊藤 健太', '000-0006', '東京都サンプル区サンプル町6-6', '090-0000-0016', 'kenta.ito@example.invalid');

-- 本社サーバーのアカウント（教材用の固定トークン）
--   role: pi_reader   = 本社の個人情報担当（個人情報の閲覧が業務上必要）
--         branch_user = 海外拠点の業務担当（出荷状況の参照だけ）
--         site_sync   = 拠点機器が使う同期用サービスアカウント（出荷状況の参照だけ）
--   is_active = FALSE は「不正利用の疑いで無効化済み」のアカウント
CREATE TABLE lab_accounts (
    account_id  INTEGER PRIMARY KEY,
    login_name  TEXT NOT NULL UNIQUE,
    api_token   TEXT NOT NULL UNIQUE,
    role        TEXT NOT NULL,
    is_active   BOOLEAN NOT NULL
);

INSERT INTO lab_accounts VALUES
(1, 'hq_privacy_officer', 'tok_hq_privacy_officer', 'pi_reader',   TRUE),
(2, 'branch_user_01',     'tok_branch_user_01',     'branch_user', TRUE),
(3, 'svc_site_sync',      'tok_svc_site_sync',      'site_sync',   TRUE),
(4, 'former_contractor',  'tok_former_contractor',  'pi_reader',   FALSE);

-- 拠点と本社のあいだの業務データ（個人情報を含まない）
CREATE TABLE lab_shipments (
    shipment_code TEXT PRIMARY KEY,
    site_code     TEXT NOT NULL,
    status        TEXT NOT NULL
);

INSERT INTO lab_shipments VALUES
('SHP-0001', 'SITE-OVERSEAS-01', 'in_transit'),
('SHP-0002', 'SITE-OVERSEAS-01', 'delivered'),
('SHP-0003', 'SITE-OVERSEAS-01', 'preparing');

-- 個人情報アクセスの監査記録（層4：アプリは追記だけ。更新・削除・読み出しはできない）
CREATE TABLE lab_pi_access_log (
    log_id        BIGSERIAL PRIMARY KEY,
    logged_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    account_id    INTEGER,
    endpoint      TEXT NOT NULL,
    entry_point   TEXT NOT NULL,
    decision      TEXT NOT NULL,
    record_count  INTEGER NOT NULL DEFAULT 0
);

-- 層3・層4（solution）：最小権限
REVOKE ALL ON DATABASE lab_hq FROM PUBLIC;
GRANT CONNECT ON DATABASE lab_hq TO hq_app;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO hq_app;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

GRANT SELECT ON lab_contacts TO hq_app;
GRANT SELECT (account_id, api_token, role, is_active) ON lab_accounts TO hq_app;
GRANT SELECT ON lab_shipments TO hq_app;
GRANT INSERT ON lab_pi_access_log TO hq_app;
GRANT USAGE ON SEQUENCE lab_pi_access_log_log_id_seq TO hq_app;
