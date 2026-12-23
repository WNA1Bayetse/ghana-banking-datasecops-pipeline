-- ============================================================================
-- Ghanaian Banking & Mobile Money DataSecOps — RBAC, Vault Isolation & Masking
-- Target Engine: PostgreSQL 16 (auto-loaded by docker-compose.yml)
-- Compliance: BoG Cyber & InfoSec Directive, Ghana Act 843, PCI-DSS v4.0
-- ============================================================================

-- 1. Segregated Schemas (Defense-in-Depth Medallion Isolation)
CREATE SCHEMA IF NOT EXISTS bronze;     -- Raw landing (ETL ingest only)
CREATE SCHEMA IF NOT EXISTS vault;      -- AES-256-GCM encrypted PII (DPO only)
CREATE SCHEMA IF NOT EXISTS silver;     -- Tokenized & masked transactions
CREATE SCHEMA IF NOT EXISTS gold;       -- Fraud, liquidity & reconciliation marts
CREATE SCHEMA IF NOT EXISTS analytics;  -- Dynamic masking views exposed to analysts
CREATE SCHEMA IF NOT EXISTS audit;      -- Append-only access & query audit trail

-- 2. Least-Privilege Roles (NOINHERIT prevents accidental privilege escalation)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_etl_pipeline') THEN
        CREATE ROLE role_etl_pipeline NOLOGIN NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_fraud_analyst') THEN
        CREATE ROLE role_fraud_analyst NOLOGIN NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_bog_compliance_auditor') THEN
        CREATE ROLE role_bog_compliance_auditor NOLOGIN NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_bi_reporter') THEN
        CREATE ROLE role_bi_reporter NOLOGIN NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_dpo_vault_admin') THEN
        CREATE ROLE role_dpo_vault_admin NOLOGIN NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_readonly_exec') THEN
        CREATE ROLE role_readonly_exec NOLOGIN NOINHERIT;
    END IF;
END
$$;

-- Lock down default PUBLIC privileges
REVOKE ALL ON SCHEMA public, bronze, vault, silver, gold, analytics, audit FROM PUBLIC;

-- 3. Core Tables Matching the Python Medallion Pipeline
CREATE TABLE IF NOT EXISTS vault.pii_vault (
    transaction_id      TEXT PRIMARY KEY,
    key_version         TEXT NOT NULL,
    ghana_card_enc      TEXT NOT NULL,
    msisdn_enc          TEXT NOT NULL,
    account_number_enc  TEXT NOT NULL,
    customer_name_enc   TEXT NOT NULL,
    vaulted_at_utc      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS silver.transactions (
    transaction_id        TEXT PRIMARY KEY,
    idempotency_key       TEXT UNIQUE NOT NULL,
    event_timestamp       TIMESTAMPTZ NOT NULL,
    settlement_date       DATE NOT NULL,
    bank_name             TEXT NOT NULL,
    bank_code             TEXT NOT NULL,
    rail                  TEXT NOT NULL CHECK (rail IN ('GIP', 'MTN_MOMO', 'TELECEL_CASH', 'ATMONEY')),
    transaction_type      TEXT NOT NULL,
    channel               TEXT NOT NULL,
    status                TEXT NOT NULL CHECK (status IN ('SETTLED', 'PENDING', 'REVERSED', 'FAILED')),
    amount_ghs            NUMERIC(18, 2) NOT NULL CHECK (amount_ghs > 0),
    fee_ghs               NUMERIC(18, 2) NOT NULL CHECK (fee_ghs >= 0),
    currency              CHAR(3) NOT NULL DEFAULT 'GHS' CHECK (currency = 'GHS'),
    merchant_id           TEXT NOT NULL,
    device_id             TEXT NOT NULL,
    ip_region             TEXT NOT NULL,
    ghana_card_token      TEXT NOT NULL,
    msisdn_token          TEXT NOT NULL,
    account_token         TEXT NOT NULL,
    customer_name_token   TEXT NOT NULL,
    account_fpt           TEXT NOT NULL,
    ghana_card_masked     TEXT NOT NULL,
    msisdn_masked         TEXT NOT NULL,
    account_masked        TEXT NOT NULL,
    customer_name_masked  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gold.fraud_alerts (
    alert_id           TEXT PRIMARY KEY,
    alert_type         TEXT NOT NULL,
    severity           TEXT NOT NULL,
    risk_score         INTEGER NOT NULL,
    account_token      TEXT NOT NULL,
    ghana_card_token   TEXT NOT NULL,
    msisdn_token       TEXT NOT NULL,
    bank_name          TEXT NOT NULL,
    rail               TEXT NOT NULL,
    trigger_tx_count   INTEGER NOT NULL,
    trigger_total_ghs  NUMERIC(18, 2) NOT NULL,
    window_start_utc   TIMESTAMPTZ NOT NULL,
    window_end_utc     TIMESTAMPTZ NOT NULL,
    alert_reason       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gold.bog_liquidity_report (
    settlement_date              DATE NOT NULL,
    bank_name                    TEXT NOT NULL,
    bank_code                    TEXT NOT NULL,
    rail                         TEXT NOT NULL,
    currency                     CHAR(3) NOT NULL,
    total_tx_count               BIGINT NOT NULL,
    gross_volume_ghs             NUMERIC(18, 2) NOT NULL,
    total_fee_revenue_ghs        NUMERIC(18, 2) NOT NULL,
    settled_tx_count             BIGINT NOT NULL,
    settled_volume_ghs           NUMERIC(18, 2) NOT NULL,
    pending_tx_count             BIGINT NOT NULL,
    pending_volume_ghs           NUMERIC(18, 2) NOT NULL,
    reversed_tx_count            BIGINT NOT NULL,
    reversed_volume_ghs          NUMERIC(18, 2) NOT NULL,
    failed_tx_count              BIGINT NOT NULL,
    net_settlement_position_ghs  NUMERIC(18, 2) NOT NULL,
    settlement_success_rate_pct  NUMERIC(5, 2) NOT NULL,
    PRIMARY KEY (settlement_date, bank_name, bank_code, rail)
);

CREATE TABLE IF NOT EXISTS gold.momo_reconciliation (
    settlement_date  DATE NOT NULL,
    bank_name        TEXT NOT NULL,
    rail             TEXT NOT NULL,
    currency         CHAR(3) NOT NULL,
    core_tx_count    BIGINT NOT NULL,
    switch_tx_count  BIGINT NOT NULL,
    tx_count_delta   BIGINT NOT NULL,
    core_gross_ghs   NUMERIC(18, 2) NOT NULL,
    switch_gross_ghs NUMERIC(18, 2) NOT NULL,
    variance_ghs     NUMERIC(18, 2) NOT NULL,
    recon_status     TEXT NOT NULL,
    PRIMARY KEY (settlement_date, bank_name, rail)
);

-- Immutable append-only audit log for vault/compliance access events
CREATE TABLE IF NOT EXISTS audit.access_events (
    audit_id        BIGSERIAL PRIMARY KEY,
    actor_role      TEXT NOT NULL DEFAULT CURRENT_USER,
    action_type     TEXT NOT NULL,
    target_object   TEXT NOT NULL,
    ticket_ref      TEXT,
    bank_code_scope TEXT,
    occurred_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. Dynamic Data Masking Functions & Analyst Views
CREATE OR REPLACE FUNCTION analytics.dynamic_mask_token(tok TEXT)
RETURNS TEXT
LANGUAGE SQL
IMMUTABLE
AS $$
    SELECT CASE
        WHEN CURRENT_USER = 'role_dpo_vault_admin' THEN tok
        WHEN tok IS NULL THEN '***'
        ELSE LEFT(tok, 14) || '...' || RIGHT(tok, 4)
    END;
$$;

-- Analysts query analytics.v_transactions_masked (never raw vault or full tokens)
CREATE OR REPLACE VIEW analytics.v_transactions_masked AS
SELECT
    transaction_id,
    event_timestamp,
    settlement_date,
    bank_name,
    bank_code,
    rail,
    transaction_type,
    channel,
    status,
    amount_ghs,
    fee_ghs,
    currency,
    merchant_id,
    ip_region,
    ghana_card_masked,
    msisdn_masked,
    account_masked,
    customer_name_masked,
    CASE
        WHEN CURRENT_USER IN ('role_fraud_analyst', 'role_bog_compliance_auditor', 'role_dpo_vault_admin')
            THEN account_fpt
        ELSE '************'
    END AS account_surrogate,
    analytics.dynamic_mask_token(ghana_card_token) AS ghana_card_ref,
    analytics.dynamic_mask_token(msisdn_token)     AS msisdn_ref
FROM silver.transactions;

CREATE OR REPLACE VIEW analytics.v_fraud_alerts_masked AS
SELECT
    alert_id,
    alert_type,
    severity,
    risk_score,
    bank_name,
    rail,
    trigger_tx_count,
    trigger_total_ghs,
    window_start_utc,
    window_end_utc,
    alert_reason,
    analytics.dynamic_mask_token(account_token)    AS account_ref,
    analytics.dynamic_mask_token(ghana_card_token) AS ghana_card_ref,
    analytics.dynamic_mask_token(msisdn_token)     AS msisdn_ref
FROM gold.fraud_alerts;

CREATE OR REPLACE VIEW analytics.v_executive_liquidity_summary AS
SELECT
    settlement_date,
    rail,
    currency,
    SUM(total_tx_count)              AS total_tx_count,
    SUM(gross_volume_ghs)            AS gross_volume_ghs,
    SUM(net_settlement_position_ghs) AS net_settlement_position_ghs,
    ROUND(AVG(settlement_success_rate_pct), 2) AS avg_success_rate_pct
FROM gold.bog_liquidity_report
GROUP BY settlement_date, rail, currency;

-- 5. Row-Level Security (RLS): Multi-Bank Tenant Isolation
-- Session sets: SET app.bank_code = 'GH040100';
ALTER TABLE silver.transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE gold.bog_liquidity_report ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_silver_bank_isolation ON silver.transactions;
CREATE POLICY p_silver_bank_isolation
    ON silver.transactions
    FOR SELECT
    USING (
        CURRENT_USER IN ('role_etl_pipeline', 'role_dpo_vault_admin', 'role_bog_compliance_auditor')
        OR bank_code = NULLIF(current_setting('app.bank_code', true), '')
    );

DROP POLICY IF EXISTS p_liquidity_bank_isolation ON gold.bog_liquidity_report;
CREATE POLICY p_liquidity_bank_isolation
    ON gold.bog_liquidity_report
    FOR SELECT
    USING (
        CURRENT_USER IN ('role_etl_pipeline', 'role_bog_compliance_auditor', 'role_readonly_exec')
        OR bank_code = NULLIF(current_setting('app.bank_code', true), '')
    );

-- 6. Explicit Least-Privilege Grants & Segregation of Duties
-- ETL pipeline: write-only into vault (NO SELECT on encrypted PII!), full manage on silver/gold
GRANT USAGE ON SCHEMA bronze, vault, silver, gold, audit TO role_etl_pipeline;
GRANT INSERT ON vault.pii_vault TO role_etl_pipeline;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA silver, gold TO role_etl_pipeline;
GRANT INSERT ON audit.access_events TO role_etl_pipeline;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA audit TO role_etl_pipeline;

-- Fraud analyst: masked views & fraud alerts only (zero access to bronze or vault)
GRANT USAGE ON SCHEMA analytics TO role_fraud_analyst;
GRANT SELECT ON analytics.v_transactions_masked TO role_fraud_analyst;
GRANT SELECT ON analytics.v_fraud_alerts_masked TO role_fraud_analyst;

-- BoG compliance auditor: masked views, liquidity report, reconciliation, read-only audit log
GRANT USAGE ON SCHEMA analytics, gold, audit TO role_bog_compliance_auditor;
GRANT SELECT ON analytics.v_transactions_masked TO role_bog_compliance_auditor;
GRANT SELECT ON gold.bog_liquidity_report, gold.momo_reconciliation TO role_bog_compliance_auditor;
GRANT SELECT ON audit.access_events TO role_bog_compliance_auditor;

-- BI reporter: reconciliation & liquidity aggregates only (no transaction-level rows)
GRANT USAGE ON SCHEMA analytics, gold TO role_bi_reporter;
GRANT SELECT ON analytics.v_executive_liquidity_summary TO role_bi_reporter;
GRANT SELECT ON gold.momo_reconciliation TO role_bi_reporter;

-- Read-only executive: aggregated executive view only
GRANT USAGE ON SCHEMA analytics TO role_readonly_exec;
GRANT SELECT ON analytics.v_executive_liquidity_summary TO role_readonly_exec;

-- DPO vault admin: audited read access to encrypted vault for lawful Act 843 / BoG requests
GRANT USAGE ON SCHEMA vault, audit TO role_dpo_vault_admin;
GRANT SELECT ON vault.pii_vault TO role_dpo_vault_admin;
GRANT INSERT, SELECT ON audit.access_events TO role_dpo_vault_admin;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA audit TO role_dpo_vault_admin;
-- Explicit protection: even DPO cannot DELETE or TRUNCATE immutable audit logs
REVOKE UPDATE, DELETE, TRUNCATE ON audit.access_events FROM PUBLIC, role_etl_pipeline, role_dpo_vault_admin, role_bog_compliance_auditor;
