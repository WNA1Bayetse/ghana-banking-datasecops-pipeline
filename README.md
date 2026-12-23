# Ghanaian Banking & Mobile Money DataSecOps Pipeline

[![DataSecOps CI](https://github.com/WNA1Bayetse/ghana-banking-datasecops-pipeline/actions/workflows/datasecops-ci.yml/badge.svg)](https://github.com/WNA1Bayetse/ghana-banking-datasecops-pipeline/actions/workflows/datasecops-ci.yml)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![DuckDB](https://img.shields.io/badge/DuckDB-Medallion_Lakehouse-FFF000?logo=duckdb&logoColor=black)
![Security](https://img.shields.io/badge/Security-AES--256--GCM_%7C_HMAC_%7C_Zero--Trust-0A7E53)
![Compliance](https://img.shields.io/badge/Compliance-BoG_%7C_Act_843_%7C_PCI--DSS_v4.0-1F4E79)

> **Portfolio-grade Data & Security Engineering (DataSecOps) reference platform** modeled for Ghanaian commercial banking (**GCB Bank**, **Ecobank Ghana**, **Fidelity Bank Ghana**), **GhIPSS Instant Pay (GIP)**, and Mobile Money interoperability (**MTN MoMo**, **Telecel Cash**, **ATMoney**).

Everything runs **100% locally with synthetic data** (zero real PII, zero cloud spend required), backed by automated **pytest**, **Bandit SAST**, **Gitleaks custom Ghana PII scanning**, **PostgreSQL RBAC/masking policies**, and **Terraform zero-trust IAM/KMS IaC**.

---

## Architecture

```mermaid
flowchart TD
    %% Styling
    classDef source fill:#0f172a,stroke:#38bdf8,stroke-width:2px,color:#f8fafc
    classDef gate fill:#1e293b,stroke:#f59e0b,stroke-width:2px,color:#fef3c7
    classDef quarantine fill:#450a0a,stroke:#ef4444,stroke-width:2px,color:#fee2e2
    classDef vault fill:#3b0764,stroke:#c084fc,stroke-width:2px,color:#f3e8ff
    classDef silver fill:#064e3b,stroke:#34d399,stroke-width:2px,color:#ecfdf5
    classDef gold fill:#1e3a8a,stroke:#60a5fa,stroke-width:2px,color:#eff6ff
    classDef gov fill:#18181b,stroke:#a1a1aa,stroke-width:2px,color:#f4f4f5

    subgraph INGEST["1. Ingestion & Validation Boundary"]
        P["<b>Synthetic Banking & MoMo Producer</b><br/>GhIPSS GIP · MTN MoMo · Telecel Cash · ATMoney"]:::source
        B["<b>Bronze Raw Landing</b><br/>HMAC-Signed JSONL Events"]:::source
        G{"<b>Zero-Trust Ingestion Gate</b><br/>HMAC Signature · Timestamp Skew · Idempotency"}:::gate
        Q["<b>Quarantine DLQ</b><br/>Replays · Tampered Payloads · Schema Errors"]:::quarantine

        P -->|Signed Stream| B
        B --> G
        G -->|Invalid / Replay| Q
    end

    subgraph CRYPTO["2. Privacy & Cryptographic Isolation"]
        T["<b>PII Tokenizer & Encryptor</b><br/>HMAC-SHA256 · FPT · AES-256-GCM + AAD"]:::gate
        V["<b>Isolated PII Vault</b><br/>AES-256-GCM Encrypted · DPO + MFA Only"]:::vault
        S["<b>Silver Tokenized Layer (Parquet + DuckDB)</b><br/>Raw Ghana Card & +233 MSISDN Dropped"]:::silver

        G -->|Valid Events| T
        T -->|Reversible PII| V
        T -->|Tokens Only| S
    end

    subgraph ANALYTICS["3. Gold Analytical & Regulatory Marts"]
        SW["<b>Switch Settlement Extract</b><br/>GhIPSS / Telco Clearing File"]:::source
        M1["<b>gold_fraud_alerts</b><br/>5-Min Velocity · AML Structuring"]:::gold
        M2["<b>gold_bog_liquidity_report</b><br/>Daily BoG Settlement Exposure"]:::gold
        M3["<b>gold_momo_reconciliation</b><br/>Core vs Switch Variance"]:::gold

        S --> M1
        S --> M2
        S --> M3
        SW --> M3
    end

    subgraph GOV["4. Zero-Trust Governance & Compliance"]
        R["<b>PostgreSQL RBAC + Dynamic Masking + RLS</b><br/><b>Terraform IAM/KMS Least Privilege</b><br/>Aligned: BoG Cyber Directive · Act 843 · PCI-DSS"]:::gov
        M1 & M2 & M3 --> R
    end

```

---

## Key Capabilities & Security Controls

| Capability | Implementation |
| :--- | :--- |
| **Replay & Tamper Defense** | Constant-time HMAC-SHA256 webhook signature verification (`hmac.compare_digest`), timestamp skew limit (`300s`), and `idempotency_key` deduplication routing replays to `quarantine_events`. |
| **Zero-Raw-PII Silver & Gold** | Raw `ghana_card`, `msisdn`, `account_number`, and `customer_name` are **dropped** before Silver writes. Replaced with domain-separated deterministic HMAC tokens (`tok_ghcard_*`, `tok_msisdn_*`, `tok_acct_*`), fixed-length numeric FPT surrogates, and masked display fields (`GHA-*********-9`, `+233*******67`). |
| **Vault Isolation + AAD** | Reversible PII is encrypted using **AES-256-GCM** with random 96-bit CSPRNG nonces, key-version envelopes (`v1:`), and **AAD bound to `field_name\|record_id`** to block cross-row/cross-field ciphertext swaps. Stored outside the analyst DuckDB file. |
| **Fail-Closed Config** | [`src/config.py`](src/config.py) reads all keys strictly from environment variables and raises `SecurityConfigError` on missing or weak keys — zero fallback/hardcoded secrets. |
| **Fraud & AML Analytics** | `gold_fraud_alerts` flags rolling 5-minute `VELOCITY_BURST`, 24-hour `STRUCTURING_SUSPECTED` (80%–99% of GHS 10,000 reporting threshold), `HIGH_VALUE_TRANSFER` (≥ GHS 50,000), and `OFF_HOURS_HIGH_RISK` (00:00–04:00 GMT) anomalies on **tokenized** accounts. |
| **BoG Reporting & Recon** | `gold_bog_liquidity_report` computes daily bank/rail gross volume, fee revenue, net settlement position, and success rates. `gold_momo_reconciliation` surfaces `MATCHED`, `MINOR_VARIANCE`, and `BREAK_INVESTIGATE` breaks against switch settlement extracts. |
| **Zero-Trust Access** | [`security/policies/rbac_masking.sql`](security/policies/rbac_masking.sql) defines `NOINHERIT` roles, dynamic masking views, multi-bank RLS (`app.bank_code`), and append-only audit logs. [`security/policies/iam_zero_trust.tf`](security/policies/iam_zero_trust.tf) enforces KMS CMK duty separation, S3 Object Lock, TLS-only bucket policies, and explicit `Deny` rules for analysts/ETL against `kms:Decrypt`. |
| **DevSecOps CI Pipeline** | [`.github/workflows/datasecops-ci.yml`](.github/workflows/datasecops-ci.yml) executes `gitleaks` (with custom Ghana Card / MSISDN rules in [`.gitleaks.toml`](.gitleaks.toml)), `git grep` PII checks, `bandit` SAST, `pytest`, an end-to-end ETL smoke run, and `terraform validate`. |

---

## Repository Structure

```text
.
├── .github/workflows/datasecops-ci.yml  # CI: Gitleaks, PII regex scan, Bandit, pytest, ETL, Terraform
├── .env.example                         # Safe template for generating CSPRNG keys locally
├── .gitignore                           # Excludes .env, .venv/, data/, *.duckdb, *.parquet, *.key
├── .gitleaks.toml                       # Custom Ghana Card / +233 MSISDN / PAN leak rules
├── docker-compose.yml                   # Local PostgreSQL 16 (RBAC auto-init) + MinIO buckets
├── pyproject.toml                       # Package, pytest & Bandit configuration
├── requirements.txt                     # Python dependencies
├── docs/
│   └── bog_act843_compliance_matrix.md  # BoG Directive, Act 843 & PCI-DSS v4.0 control mapping
├── security/
│   ├── threat_model_stride.md           # STRIDE threat model with exact code-level mitigations
│   └── policies/
│       ├── rbac_masking.sql             # PostgreSQL schemas, roles, RLS, masking views & audit log
│       └── iam_zero_trust.tf            # AWS KMS CMK, S3 SSE-KMS + Object Lock, zero-trust IAM
├── src/
│   ├── config.py                        # Env-only fail-closed config & thresholds
│   ├── ingestion/mock_ghipss_producer.py# Synthetic GIP/MoMo producer + injected anomalies
│   ├── security/tokenizer.py            # HMAC tokenization, FPT, AES-256-GCM+AAD, webhook HMAC
│   └── pipelines/medallion_etl.py       # Bronze -> Quarantine / Vault + Silver -> 3 Gold marts
└── tests/
    └── test_security_and_pipeline.py    # Crypto, fail-closed, zero-PII leak & fraud/recon tests
```

---

## Quickstart (Local — No Cloud Credentials Needed)

### Windows (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Generate ephemeral session keys (never commit secrets!)
$env:TOKENIZATION_HMAC_KEY = python -c "import secrets; print(secrets.token_hex(32))"
$env:PII_AES_GCM_KEY       = python -c "import secrets, base64; print(base64.b64encode(secrets.token_bytes(32)).decode())"
$env:WEBHOOK_SIGNING_SECRET = python -c "import secrets; print(secrets.token_hex(32))"

# Generate signed synthetic GIP & MoMo events + switch settlement extract
python -m src.ingestion.mock_ghipss_producer --count 150 --seed 42

# Execute Bronze -> Quarantine / Vault + Silver -> Gold ETL
python -m src.pipelines.medallion_etl

# Verify tests and Python SAST
pytest
bandit -r src -c pyproject.toml
```

### Linux / macOS (Bash)
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

export TOKENIZATION_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export PII_AES_GCM_KEY="$(python -c 'import secrets, base64; print(base64.b64encode(secrets.token_bytes(32)).decode())')"
export WEBHOOK_SIGNING_SECRET="$(python -c 'import secrets; print(secrets.token_hex(32))')"

python -m src.ingestion.mock_ghipss_producer --count 150 --seed 42
python -m src.pipelines.medallion_etl
pytest && bandit -r src -c pyproject.toml
```

### Optional Local PostgreSQL + MinIO Stack
```bash
cp .env.example .env   # Replace placeholder passwords with local values
docker compose up -d
```
PostgreSQL automatically runs [`security/policies/rbac_masking.sql`](security/policies/rbac_masking.sql) on startup, creating isolated schemas, roles, RLS policies, masking views, and immutable audit logs. MinIO initializes private `bronze-raw`, `quarantine-dlq`, `pii-vault-encrypted`, `silver-tokenized`, and `gold-analytics` buckets.

---

## Compliance Summary

Technical controls in this repository align with:
- **Bank of Ghana Cyber and Information Security Directive (2018):** Cryptographic protection, segregation of duties, daily liquidity/reconciliation reporting, tamper-evident audit logging, and automated vulnerability scanning.
- **Ghana Data Protection Act, 2012 (Act 843):** Data minimization, pseudonymisation prior to analytics, DPO-gated lawful vault access for DSAR/SAR requests, and breach-prevention controls.
- **PCI-DSS v4.0 (relevant data-engineering scope):** AES-256 encryption, TLS enforcement, least-privilege IAM, masking, and secure SDLC scanning (raw PAN is intentionally excluded to keep analytics out of CDE scope).

See the full mapping in [`docs/bog_act843_compliance_matrix.md`](docs/bog_act843_compliance_matrix.md) and threat analysis in [`security/threat_model_stride.md`](security/threat_model_stride.md).

---

## Interview Talking Points (Principal DataSecOps)

1. **Why combine deterministic HMAC tokenization *and* AES-256-GCM encryption instead of choosing just one?**  
   Deterministic domain-separated HMAC tokens allow cross-table joins, deduplication, and rolling AML/velocity analytics in Silver/Gold with *zero* decryption capability. AES-256-GCM (with AAD) sits separately in a DPO-only vault for lawful regulatory disclosures (Act 843 / BoG / FIC) where reversible identity lookup is strictly required.
2. **Why bind AAD (`field_name|record_id`) into AES-256-GCM?**  
   Without AAD, a privileged insider with DB write access can silently swap a valid encrypted `ghana_card_enc` blob between two transactions. Binding field and row context turns any ciphertext swap into an authenticated `InvalidTag` failure.
3. **Why treat key rotation differently for HMAC vs AES-GCM?**  
   AES-GCM envelopes carry a key-version prefix (`v1:`), allowing zero-downtime rotation by keeping previous keys decrypt-only during re-encryption. Rotating the HMAC key immediately breaks longitudinal fraud velocity windows and customer joins, so it requires dual-write re-indexing.
4. **How does the architecture prevent insider PII leaks even if a BI account is compromised?**  
   Defense in depth: raw PII is physically dropped before Silver, the vault lives outside the analytical DuckDB/schema, PostgreSQL applies `NOINHERIT` roles + dynamic masking views + multi-bank RLS, and IAM enforces explicit `Deny` on `kms:Decrypt` and `vault/*`.
5. **What would you change first when promoting this from portfolio to a Tier-1 Ghanaian bank?**  
   Replace env-var keys with FIPS 140-3 HSM/KMS envelope encryption, swap batch JSONL/DuckDB for Kafka/mTLS + Spark/Flink/dbt on private VPC endpoints, persist idempotency state in Redis/Postgres across workers, stream audit logs to a separate WORM-locked SIEM account, and complete BoG cloud outsourcing & DPC cross-border assessments.

---

> **Disclaimer:** All customer names, Ghana Card numbers, MSISDNs, bank accounts, and transaction values are 100% synthetic and generated at runtime.
