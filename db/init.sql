-- Lab document download portal (vulnerable main branch). All data is fictional.

-- Weakness: the application role written in the web-root settings file is a SUPERUSER.
CREATE ROLE lab_portal_app LOGIN SUPERUSER PASSWORD 'lab_portal_demo_pw';

CREATE TABLE portal_accounts (
    account_id   integer PRIMARY KEY,
    system_id    text NOT NULL UNIQUE,
    company_name text NOT NULL,
    contact_name text NOT NULL,
    email        text NOT NULL UNIQUE,
    phone        text NOT NULL,
    account_kind text NOT NULL CHECK (account_kind IN ('partner', 'staff')),
    -- Weakness: reversible XOR "encryption"; the key is PASSWORD_ENC_KEY in the same settings file.
    password_enc text NOT NULL
);

CREATE TABLE portal_documents (
    doc_id     integer PRIMARY KEY,
    account_id integer NOT NULL REFERENCES portal_accounts(account_id),
    doc_no     text NOT NULL,
    doc_type   text NOT NULL CHECK (doc_type IN ('invoice', 'delivery_note')),
    title      text NOT NULL,
    issued_on  date NOT NULL
);

-- Prepared for monitoring, but nothing writes to it on this branch.
CREATE TABLE security_events (
    event_id   bigserial PRIMARY KEY,
    event_type text NOT NULL,
    target     text NOT NULL,
    source_ip  text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Passwords (fictional): accounts 1 and 2 share 'Sample-Pass-2026', account 3 'Lab-Suzuki-0003', account 4 'Lab-Staff-0004'.
INSERT INTO portal_accounts VALUES
  (1, '10000001', 'サンプル管材株式会社',   '山田 太郎', 'taro.yamada@example.invalid',   '090-0000-0011', 'partner', 'wcg45hsDq3dXrCxKC/v5pw=='),
  (2, '10000002', 'テスト設備工業株式会社', '佐藤 花子', 'hanako.sato@example.invalid',   '090-0000-0022', 'partner', 'wcg45hsDq3dXrCxKC/v5pw=='),
  (3, '10000003', '架空バルブ商会',         '鈴木 一郎', 'ichiro.suzuki@example.invalid', '090-0000-0033', 'partner', '3sg3uyQT/FJdtnJXCfv4'),
  (4, '20000001', 'ラボ社内（従業員）',     '伊藤 美咲', 'misaki.ito@example.invalid',    '090-0000-0044', 'staff',   '3sg3uyQS50FQ8m9XCf8=');

INSERT INTO portal_documents VALUES
  (101, 1, 'INV-2026-0101', 'invoice',       '2026年10月分 請求書（東京都サンプル区）',   '2026-10-31'),
  (102, 1, 'DN-2026-0102',  'delivery_note', '2026年10月分 納品書（東京都サンプル区）',   '2026-10-31'),
  (201, 2, 'INV-2026-0201', 'invoice',       '2026年10月分 請求書（東京都サンプル市）',   '2026-10-31'),
  (301, 3, 'DN-2026-0301',  'delivery_note', '2026年10月分 納品書（東京都サンプル町）',   '2026-10-31');
