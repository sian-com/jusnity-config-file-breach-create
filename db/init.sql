-- Lab document download portal (hardened solution branch). All data is fictional.

-- Fix (layer 2): non-superuser application role with a rotated password.
CREATE ROLE lab_portal_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
  PASSWORD 'lab_portal_rotated_pw_2026';

REVOKE ALL ON DATABASE lab_portal FROM PUBLIC;
GRANT CONNECT ON DATABASE lab_portal TO lab_portal_app;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_portal_app;

CREATE TABLE portal_accounts (
    account_id    integer PRIMARY KEY,
    system_id     text NOT NULL UNIQUE,
    company_name  text NOT NULL,
    contact_name  text NOT NULL,
    email         text NOT NULL UNIQUE,
    phone         text NOT NULL,
    account_kind  text NOT NULL CHECK (account_kind IN ('partner', 'staff')),
    -- Fix (layer 3): salted PBKDF2-HMAC-SHA256 (600,000 iterations); nothing to decrypt.
    password_hash text NOT NULL CHECK (password_hash LIKE 'pbkdf2_sha256$%')
);

CREATE TABLE portal_documents (
    doc_id     integer PRIMARY KEY,
    account_id integer NOT NULL REFERENCES portal_accounts(account_id),
    doc_no     text NOT NULL,
    doc_type   text NOT NULL CHECK (doc_type IN ('invoice', 'delivery_note')),
    title      text NOT NULL,
    issued_on  date NOT NULL
);

CREATE TABLE security_events (
    event_id   bigserial PRIMARY KEY,
    event_type text NOT NULL,
    target     text NOT NULL,
    source_ip  text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Least privilege: only the columns and operations the app uses.
GRANT SELECT (account_id, company_name, email, password_hash) ON portal_accounts TO lab_portal_app;
GRANT SELECT (doc_id, account_id, doc_no, doc_type, title, issued_on) ON portal_documents TO lab_portal_app;
-- Fix (layer 4): append-only for the app (no SELECT / UPDATE / DELETE on security_events).
GRANT INSERT (event_type, target, source_ip) ON security_events TO lab_portal_app;
GRANT USAGE ON SEQUENCE security_events_event_id_seq TO lab_portal_app;

-- Same fictional passwords as main (accounts 1 and 2 share 'Sample-Pass-2026'), now hashed with per-user salts.
INSERT INTO portal_accounts VALUES
  (1, '10000001', 'サンプル管材株式会社',   '山田 太郎', 'taro.yamada@example.invalid',   '090-0000-0011', 'partner', 'pbkdf2_sha256$600000$+xVxIieqeTng24Uc2UYidQ==$jVd9gRf+/mYUFvvO8QcaeNKN5NQ+4UHvJlz6FmSwFpg='),
  (2, '10000002', 'テスト設備工業株式会社', '佐藤 花子', 'hanako.sato@example.invalid',   '090-0000-0022', 'partner', 'pbkdf2_sha256$600000$jjYKTo3z8PfMZ95FUoyKvg==$3i4qmERfYKUgv/P+lBdqHqoNmnzY9z0nV5hTM85iPUM='),
  (3, '10000003', '架空バルブ商会',         '鈴木 一郎', 'ichiro.suzuki@example.invalid', '090-0000-0033', 'partner', 'pbkdf2_sha256$600000$R7dHz6p2W9m5jHDgFgmxqA==$EaOm09UGnfVOoGXQdM/m2CKPU66+6fLUpb+CMunxjrU='),
  (4, '20000001', 'ラボ社内（従業員）',     '伊藤 美咲', 'misaki.ito@example.invalid',    '090-0000-0044', 'staff',   'pbkdf2_sha256$600000$Hwryqx27qqXfOy4o+ijU0w==$1k5N3uf9Nldk/mCFZzw6GKZ3lzamMYoS7+TBhhRMltE=');

INSERT INTO portal_documents VALUES
  (101, 1, 'INV-2026-0101', 'invoice',       '2026年10月分 請求書（東京都サンプル区）',   '2026-10-31'),
  (102, 1, 'DN-2026-0102',  'delivery_note', '2026年10月分 納品書（東京都サンプル区）',   '2026-10-31'),
  (201, 2, 'INV-2026-0201', 'invoice',       '2026年10月分 請求書（東京都サンプル市）',   '2026-10-31'),
  (301, 3, 'DN-2026-0301',  'delivery_note', '2026年10月分 納品書（東京都サンプル町）',   '2026-10-31');
