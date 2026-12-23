"""Medallion ETL pipeline for Ghanaian Banking, GIP & MoMo Interoperability.

Flow:
    Bronze (signed raw JSONL)
      -> Signature, Schema & Idempotency Gate
         |-- Invalid / Poisoned / Replayed -> Quarantine DLQ (Parquet + DuckDB)
         |-- Valid -> PIITokenizer
                |-- AES-256-GCM encrypted blobs -> Isolated PII Vault (DPO only)
                |-- Raw PII dropped; tokens + masked display fields -> Silver (Parquet + DuckDB)
      -> Gold Analytical Marts (DuckDB + Parquet):
         1. gold_fraud_alerts          (velocity, structuring, high-value, off-hours)
         2. gold_bog_liquidity_report  (daily BoG liquidity & settlement exposure)
         3. gold_momo_reconciliation   (core banking vs switch settlement variance)
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import duckdb
import pandas as pd

from src.config import (
    FraudThresholds,
    PipelinePaths,
    load_crypto_config,
)
from src.security.tokenizer import (
    GHANA_CARD_REGEX,
    GHANA_MSISDN_REGEX,
    PIITokenizer,
    mask_account,
    mask_ghana_card,
    mask_msisdn,
    mask_name,
    verify_webhook_signature,
)

logger = logging.getLogger(__name__)

RAW_PII_FIELDS = ("ghana_card", "msisdn", "account_number", "customer_name")
ALLOWED_RAILS = {"GIP", "MTN_MOMO", "TELECEL_CASH", "ATMONEY"}
ALLOWED_STATUSES = {"SETTLED", "PENDING", "REVERSED", "FAILED"}
REQUIRED_FIELDS = {
    "transaction_id",
    "idempotency_key",
    "event_timestamp",
    "settlement_date",
    "bank_name",
    "bank_code",
    "rail",
    "transaction_type",
    "channel",
    "status",
    "amount_ghs",
    "fee_ghs",
    "currency",
    "merchant_id",
    "device_id",
    "ip_region",
    *RAW_PII_FIELDS,
}


@dataclass(frozen=True)
class ETLRunSummary:
    bronze_total: int
    silver_valid: int
    quarantined_total: int
    vault_records: int
    fraud_alerts: int
    liquidity_rows: int
    reconciliation_rows: int


def _parse_iso_utc(raw: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (ValueError, TypeError, AttributeError):
        return None


def _validate_payload(payload: dict[str, Any], seen_idempotency: set[str]) -> list[str]:
    """Validate event schema, business invariants, PII formats, and replay uniqueness."""
    errors: list[str] = []
    missing = sorted(REQUIRED_FIELDS - set(payload.keys()))
    if missing:
        errors.append(f"MISSING_FIELDS:{','.join(missing)}")
        return errors

    idem_key = str(payload.get("idempotency_key", "")).strip()
    if not idem_key:
        errors.append("EMPTY_IDEMPOTENCY_KEY")
    elif idem_key in seen_idempotency:
        errors.append("REPLAY_DUPLICATE_IDEMPOTENCY_KEY")

    if payload.get("currency") != "GHS":
        errors.append("INVALID_CURRENCY")

    try:
        amount = float(payload["amount_ghs"])
        if amount <= 0:
            errors.append("NON_POSITIVE_AMOUNT")
    except (TypeError, ValueError):
        errors.append("INVALID_AMOUNT_TYPE")

    try:
        fee = float(payload["fee_ghs"])
        if fee < 0:
            errors.append("NEGATIVE_FEE")
    except (TypeError, ValueError):
        errors.append("INVALID_FEE_TYPE")

    if payload.get("rail") not in ALLOWED_RAILS:
        errors.append("INVALID_RAIL")

    if payload.get("status") not in ALLOWED_STATUSES:
        errors.append("INVALID_STATUS")

    if _parse_iso_utc(str(payload.get("event_timestamp", ""))) is None:
        errors.append("INVALID_EVENT_TIMESTAMP")

    gh_card = str(payload.get("ghana_card", "")).strip().upper()
    if not GHANA_CARD_REGEX.match(gh_card):
        errors.append("INVALID_GHANA_CARD_FORMAT")

    msisdn = str(payload.get("msisdn", "")).strip()
    if not GHANA_MSISDN_REGEX.match(msisdn):
        errors.append("INVALID_MSISDN_FORMAT")

    if len(str(payload.get("account_number", "")).strip()) < 8:
        errors.append("INVALID_ACCOUNT_NUMBER")

    return errors


def _build_fraud_alerts(silver_df: pd.DataFrame, thresholds: FraudThresholds) -> pd.DataFrame:
    """Detect velocity bursts, AML structuring, high-value, and off-hours anomalies."""
    columns = [
        "alert_id",
        "alert_type",
        "severity",
        "risk_score",
        "account_token",
        "ghana_card_token",
        "msisdn_token",
        "bank_name",
        "rail",
        "trigger_tx_count",
        "trigger_total_ghs",
        "window_start_utc",
        "window_end_utc",
        "alert_reason",
    ]
    if silver_df.empty:
        return pd.DataFrame(columns=columns)

    df = silver_df.copy()
    df["event_dt"] = pd.to_datetime(df["event_timestamp"], utc=True)
    df = df.sort_values("event_dt").reset_index(drop=True)

    alerts: list[dict[str, Any]] = []
    alert_seq = 1
    seen_alert_keys: set[tuple[str, str, str]] = set()

    # 1. High-value single transfers
    hv_rows = df[df["amount_ghs"] >= thresholds.high_value_threshold_ghs]
    for _, row in hv_rows.iterrows():
        key = ("HIGH_VALUE_TRANSFER", row["account_token"], row["transaction_id"])
        if key in seen_alert_keys:
            continue
        seen_alert_keys.add(key)
        alerts.append(
            {
                "alert_id": f"ALT-{alert_seq:05d}",
                "alert_type": "HIGH_VALUE_TRANSFER",
                "severity": "HIGH",
                "risk_score": 80,
                "account_token": row["account_token"],
                "ghana_card_token": row["ghana_card_token"],
                "msisdn_token": row["msisdn_token"],
                "bank_name": row["bank_name"],
                "rail": row["rail"],
                "trigger_tx_count": 1,
                "trigger_total_ghs": round(float(row["amount_ghs"]), 2),
                "window_start_utc": row["event_dt"].isoformat(),
                "window_end_utc": row["event_dt"].isoformat(),
                "alert_reason": (
                    f"Single transfer >= GHS {thresholds.high_value_threshold_ghs:,.2f} "
                    f"(tx {row['transaction_id']})"
                ),
            }
        )
        alert_seq += 1

    # 2. Off-hours high-risk transfers (00:00 - 04:00 UTC/GMT; Ghana is GMT+0)
    off_hours = df[(df["event_dt"].dt.hour < 4) & (df["amount_ghs"] >= thresholds.off_hours_amount_ghs)]
    for _, row in off_hours.iterrows():
        key = ("OFF_HOURS_HIGH_RISK", row["account_token"], row["transaction_id"])
        if key in seen_alert_keys:
            continue
        seen_alert_keys.add(key)
        alerts.append(
            {
                "alert_id": f"ALT-{alert_seq:05d}",
                "alert_type": "OFF_HOURS_HIGH_RISK",
                "severity": "MEDIUM",
                "risk_score": 60,
                "account_token": row["account_token"],
                "ghana_card_token": row["ghana_card_token"],
                "msisdn_token": row["msisdn_token"],
                "bank_name": row["bank_name"],
                "rail": row["rail"],
                "trigger_tx_count": 1,
                "trigger_total_ghs": round(float(row["amount_ghs"]), 2),
                "window_start_utc": row["event_dt"].isoformat(),
                "window_end_utc": row["event_dt"].isoformat(),
                "alert_reason": (
                    f"Off-hours (00:00-04:00 GMT) transfer >= GHS {thresholds.off_hours_amount_ghs:,.2f} "
                    f"(tx {row['transaction_id']})"
                ),
            }
        )
        alert_seq += 1

    # 3. Rolling velocity burst & 4. Structuring / smurfing per tokenized account
    vel_window = timedelta(minutes=thresholds.velocity_window_minutes)
    str_window = timedelta(hours=thresholds.structuring_window_hours)

    for acct_tok, group in df.groupby("account_token", sort=False):
        grp = group.sort_values("event_dt").reset_index(drop=True)
        # Velocity check
        left = 0
        flagged_velocity_day: set[str] = set()
        for right in range(len(grp)):
            while grp.loc[right, "event_dt"] - grp.loc[left, "event_dt"] > vel_window:
                left += 1
            win_slice = grp.iloc[left : right + 1]
            tx_cnt = len(win_slice)
            total_amt = float(win_slice["amount_ghs"].sum())
            day_key = grp.loc[right, "event_dt"].date().isoformat()
            if (
                day_key not in flagged_velocity_day
                and (
                    tx_cnt >= thresholds.velocity_max_tx_count
                    or total_amt >= thresholds.velocity_max_amount_ghs
                )
                and tx_cnt >= 2
            ):
                flagged_velocity_day.add(day_key)
                row = grp.loc[right]
                alerts.append(
                    {
                        "alert_id": f"ALT-{alert_seq:05d}",
                        "alert_type": "VELOCITY_BURST",
                        "severity": "CRITICAL",
                        "risk_score": 95,
                        "account_token": str(acct_tok),
                        "ghana_card_token": row["ghana_card_token"],
                        "msisdn_token": row["msisdn_token"],
                        "bank_name": row["bank_name"],
                        "rail": row["rail"],
                        "trigger_tx_count": int(tx_cnt),
                        "trigger_total_ghs": round(total_amt, 2),
                        "window_start_utc": win_slice["event_dt"].iloc[0].isoformat(),
                        "window_end_utc": win_slice["event_dt"].iloc[-1].isoformat(),
                        "alert_reason": (
                            f"{tx_cnt} transfers totaling GHS {total_amt:,.2f} "
                            f"within {thresholds.velocity_window_minutes}-min window"
                        ),
                    }
                )
                alert_seq += 1

        # Structuring / smurfing check: multiple tx individually below threshold
        # summing at or above the reporting threshold inside 24h
        sub_thresh = grp[
            (grp["amount_ghs"] >= thresholds.structuring_report_threshold_ghs * 0.80)
            & (grp["amount_ghs"] < thresholds.structuring_report_threshold_ghs)
        ].reset_index(drop=True)
        left = 0
        flagged_structuring_day: set[str] = set()
        for right in range(len(sub_thresh)):
            while sub_thresh.loc[right, "event_dt"] - sub_thresh.loc[left, "event_dt"] > str_window:
                left += 1
            win_slice = sub_thresh.iloc[left : right + 1]
            tx_cnt = len(win_slice)
            total_amt = float(win_slice["amount_ghs"].sum())
            day_key = sub_thresh.loc[right, "event_dt"].date().isoformat()
            if (
                day_key not in flagged_structuring_day
                and tx_cnt >= thresholds.structuring_min_tx_count
                and total_amt >= thresholds.structuring_report_threshold_ghs
            ):
                flagged_structuring_day.add(day_key)
                row = sub_thresh.loc[right]
                alerts.append(
                    {
                        "alert_id": f"ALT-{alert_seq:05d}",
                        "alert_type": "STRUCTURING_SUSPECTED",
                        "severity": "CRITICAL",
                        "risk_score": 92,
                        "account_token": str(acct_tok),
                        "ghana_card_token": row["ghana_card_token"],
                        "msisdn_token": row["msisdn_token"],
                        "bank_name": row["bank_name"],
                        "rail": row["rail"],
                        "trigger_tx_count": int(tx_cnt),
                        "trigger_total_ghs": round(total_amt, 2),
                        "window_start_utc": win_slice["event_dt"].iloc[0].isoformat(),
                        "window_end_utc": win_slice["event_dt"].iloc[-1].isoformat(),
                        "alert_reason": (
                            f"{tx_cnt} sub-threshold transfers (80%-99% of GHS "
                            f"{thresholds.structuring_report_threshold_ghs:,.0f}) summing to "
                            f"GHS {total_amt:,.2f} within {thresholds.structuring_window_hours}h"
                        ),
                    }
                )
                alert_seq += 1

    return pd.DataFrame(alerts, columns=columns)


_TABLE_REPLACE_SQL: dict[str, str] = {
    "silver_transactions": "CREATE OR REPLACE TABLE silver_transactions AS SELECT * FROM _staging_df",
    "quarantine_events": "CREATE OR REPLACE TABLE quarantine_events AS SELECT * FROM _staging_df",
    "gold_fraud_alerts": "CREATE OR REPLACE TABLE gold_fraud_alerts AS SELECT * FROM _staging_df",
    "gold_bog_liquidity_report": (
        "CREATE OR REPLACE TABLE gold_bog_liquidity_report AS SELECT * FROM _staging_df"
    ),
    "gold_momo_reconciliation": (
        "CREATE OR REPLACE TABLE gold_momo_reconciliation AS SELECT * FROM _staging_df"
    ),
}


def _write_duckdb_table(conn: duckdb.DuckDBPyConnection, table_name: str, df: pd.DataFrame) -> None:
    sql_stmt = _TABLE_REPLACE_SQL.get(table_name)
    if sql_stmt is None:
        raise ValueError(f"Unexpected table name: {table_name}")
    conn.register("_staging_df", df)
    conn.execute(sql_stmt)
    conn.unregister("_staging_df")


def run_medallion_etl(
    paths: PipelinePaths | None = None,
    thresholds: FraudThresholds | None = None,
    reference_time: datetime | None = None,
    verify_signatures: bool = True,
) -> ETLRunSummary:
    """Execute full Bronze -> Quarantine / Vault + Silver -> Gold pipeline."""
    cfg_paths = paths or PipelinePaths.from_env()
    cfg_paths.ensure_dirs()
    cfg_thresholds = thresholds or FraudThresholds.from_env()
    crypto_cfg = load_crypto_config()
    tokenizer = PIITokenizer(crypto_cfg)

    if not cfg_paths.bronze_events.exists():
        raise FileNotFoundError(
            f"Bronze input not found at {cfg_paths.bronze_events}. "
            "Run mock_ghipss_producer first."
        )

    silver_rows: list[dict[str, Any]] = []
    vault_rows: list[dict[str, Any]] = []
    quarantine_rows: list[dict[str, Any]] = []
    seen_idempotency: set[str] = set()
    bronze_total = 0

    with cfg_paths.bronze_events.open("r", encoding="utf-8") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            bronze_total += 1
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError:
                quarantine_rows.append(
                    {
                        "line_number": line_no,
                        "transaction_id": "UNPARSEABLE",
                        "idempotency_key": "UNPARSEABLE",
                        "rejection_reasons": "INVALID_JSON",
                        "quarantined_at_utc": datetime.now(timezone.utc).isoformat(),
                    }
                )
                continue

            if "payload" in record and isinstance(record["payload"], dict):
                payload = record["payload"]
                headers = record.get("headers", {})
            else:
                payload = record
                headers = {}

            reasons: list[str] = []
            if verify_signatures:
                sig = str(headers.get("X-GhIPSS-Signature", ""))
                sig_ts = str(headers.get("X-GhIPSS-Timestamp", ""))
                ok, sig_reason = verify_webhook_signature(
                    payload=payload,
                    timestamp_iso=sig_ts,
                    signature=sig,
                    signing_secret=crypto_cfg.webhook_signing_secret,
                    max_skew_seconds=crypto_cfg.webhook_max_skew_seconds,
                    now_utc=reference_time,
                )
                if not ok:
                    reasons.append(sig_reason)

            reasons.extend(_validate_payload(payload, seen_idempotency))

            if reasons:
                quarantine_rows.append(
                    {
                        "line_number": line_no,
                        "transaction_id": str(payload.get("transaction_id", "UNKNOWN")),
                        "idempotency_key": str(payload.get("idempotency_key", "UNKNOWN")),
                        "rejection_reasons": "|".join(reasons),
                        "quarantined_at_utc": datetime.now(timezone.utc).isoformat(),
                    }
                )
                continue

            seen_idempotency.add(str(payload["idempotency_key"]).strip())
            tx_id = str(payload["transaction_id"])

            # Store AES-256-GCM encrypted reversible PII ONLY in isolated vault table
            vault_entry: dict[str, Any] = {
                "transaction_id": tx_id,
                "key_version": crypto_cfg.aes_key_version,
                "vaulted_at_utc": datetime.now(timezone.utc).isoformat(),
            }
            for pii_field in RAW_PII_FIELDS:
                vault_entry[f"{pii_field}_enc"] = tokenizer.encrypt_field(
                    pii_field, tx_id, str(payload[pii_field])
                )
            vault_rows.append(vault_entry)

            # Build Silver record strictly WITHOUT any raw PII columns
            silver_rows.append(
                {
                    "transaction_id": tx_id,
                    "idempotency_key": str(payload["idempotency_key"]),
                    "event_timestamp": str(payload["event_timestamp"]),
                    "settlement_date": str(payload["settlement_date"]),
                    "bank_name": str(payload["bank_name"]),
                    "bank_code": str(payload["bank_code"]),
                    "rail": str(payload["rail"]),
                    "transaction_type": str(payload["transaction_type"]),
                    "channel": str(payload["channel"]),
                    "status": str(payload["status"]),
                    "amount_ghs": round(float(payload["amount_ghs"]), 2),
                    "fee_ghs": round(float(payload["fee_ghs"]), 2),
                    "currency": "GHS",
                    "merchant_id": str(payload["merchant_id"]),
                    "device_id": str(payload["device_id"]),
                    "ip_region": str(payload["ip_region"]),
                    # Deterministic HMAC tokens (joinable & fraud-groupable)
                    "ghana_card_token": tokenizer.tokenize("ghana_card", str(payload["ghana_card"])),
                    "msisdn_token": tokenizer.tokenize("msisdn", str(payload["msisdn"])),
                    "account_token": tokenizer.tokenize("account_number", str(payload["account_number"])),
                    "customer_name_token": tokenizer.tokenize("customer_name", str(payload["customer_name"])),
                    # Format-preserving surrogate account number for legacy downstream tools
                    "account_fpt": tokenizer.fpt_numeric_token(
                        "account_number", str(payload["account_number"]), length=12
                    ),
                    # Pre-masked display strings safe for analyst views
                    "ghana_card_masked": mask_ghana_card(str(payload["ghana_card"])),
                    "msisdn_masked": mask_msisdn(str(payload["msisdn"])),
                    "account_masked": mask_account(str(payload["account_number"])),
                    "customer_name_masked": mask_name(str(payload["customer_name"])),
                }
            )

    silver_df = pd.DataFrame(silver_rows)
    vault_df = pd.DataFrame(vault_rows)
    quarantine_df = pd.DataFrame(
        quarantine_rows,
        columns=[
            "line_number",
            "transaction_id",
            "idempotency_key",
            "rejection_reasons",
            "quarantined_at_utc",
        ],
    )

    # Persist Silver, isolated Vault, and Quarantine Parquet artifacts
    silver_df.to_parquet(cfg_paths.silver_parquet, index=False)
    vault_df.to_parquet(cfg_paths.vault_parquet, index=False)
    quarantine_df.to_parquet(cfg_paths.quarantine_parquet, index=False)

    # Load Silver + Quarantine into analytical DuckDB (Vault is NEVER loaded into analyst DB!)
    conn = duckdb.connect(str(cfg_paths.duckdb_path))
    try:
        _write_duckdb_table(conn, "silver_transactions", silver_df)
        _write_duckdb_table(conn, "quarantine_events", quarantine_df)

        # Gold Mart 1: Fraud & AML Alerts
        fraud_df = _build_fraud_alerts(silver_df, cfg_thresholds)
        _write_duckdb_table(conn, "gold_fraud_alerts", fraud_df)
        fraud_df.to_parquet(cfg_paths.gold_dir / "gold_fraud_alerts.parquet", index=False)

        # Gold Mart 2: Bank of Ghana Daily Liquidity & Settlement Report
        liquidity_df = conn.execute(
            """
            SELECT
                settlement_date,
                bank_name,
                bank_code,
                rail,
                currency,
                COUNT(*) AS total_tx_count,
                ROUND(SUM(amount_ghs), 2) AS gross_volume_ghs,
                ROUND(SUM(fee_ghs), 2) AS total_fee_revenue_ghs,
                SUM(CASE WHEN status = 'SETTLED' THEN 1 ELSE 0 END) AS settled_tx_count,
                ROUND(SUM(CASE WHEN status = 'SETTLED' THEN amount_ghs ELSE 0 END), 2) AS settled_volume_ghs,
                SUM(CASE WHEN status = 'PENDING' THEN 1 ELSE 0 END) AS pending_tx_count,
                ROUND(SUM(CASE WHEN status = 'PENDING' THEN amount_ghs ELSE 0 END), 2) AS pending_volume_ghs,
                SUM(CASE WHEN status = 'REVERSED' THEN 1 ELSE 0 END) AS reversed_tx_count,
                ROUND(SUM(CASE WHEN status = 'REVERSED' THEN amount_ghs ELSE 0 END), 2) AS reversed_volume_ghs,
                SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END) AS failed_tx_count,
                ROUND(
                    SUM(CASE WHEN status = 'SETTLED' THEN amount_ghs - fee_ghs ELSE 0 END), 2
                ) AS net_settlement_position_ghs,
                ROUND(
                    100.0 * SUM(CASE WHEN status = 'SETTLED' THEN 1 ELSE 0 END) / NULLIF(COUNT(*), 0),
                    2
                ) AS settlement_success_rate_pct
            FROM silver_transactions
            GROUP BY settlement_date, bank_name, bank_code, rail, currency
            ORDER BY settlement_date DESC, bank_name, rail
            """
        ).df()
        _write_duckdb_table(conn, "gold_bog_liquidity_report", liquidity_df)
        liquidity_df.to_parquet(cfg_paths.gold_dir / "gold_bog_liquidity_report.parquet", index=False)

        # Gold Mart 3: MoMo & GIP Cross-Rail Reconciliation
        switch_rows: list[dict[str, Any]] = []
        if cfg_paths.bronze_switch_settlement.exists():
            with cfg_paths.bronze_switch_settlement.open("r", encoding="utf-8") as sw_handle:
                for line in sw_handle:
                    stripped = line.strip()
                    if stripped:
                        switch_rows.append(json.loads(stripped))

        switch_df = pd.DataFrame(
            switch_rows,
            columns=[
                "settlement_date",
                "bank_name",
                "rail",
                "switch_tx_count",
                "switch_gross_ghs",
                "currency",
            ],
        )
        conn.register("_switch_df", switch_df)
        recon_df = conn.execute(
            """
            WITH core_settled AS (
                SELECT
                    settlement_date,
                    bank_name,
                    rail,
                    currency,
                    COUNT(*) AS core_tx_count,
                    ROUND(SUM(amount_ghs), 2) AS core_gross_ghs
                FROM silver_transactions
                WHERE status = 'SETTLED'
                GROUP BY settlement_date, bank_name, rail, currency
            )
            SELECT
                COALESCE(c.settlement_date, s.settlement_date) AS settlement_date,
                COALESCE(c.bank_name, s.bank_name) AS bank_name,
                COALESCE(c.rail, s.rail) AS rail,
                COALESCE(c.currency, s.currency, 'GHS') AS currency,
                COALESCE(c.core_tx_count, 0) AS core_tx_count,
                COALESCE(s.switch_tx_count, 0) AS switch_tx_count,
                COALESCE(c.core_tx_count, 0) - COALESCE(s.switch_tx_count, 0) AS tx_count_delta,
                ROUND(COALESCE(c.core_gross_ghs, 0.0), 2) AS core_gross_ghs,
                ROUND(COALESCE(s.switch_gross_ghs, 0.0), 2) AS switch_gross_ghs,
                ROUND(COALESCE(c.core_gross_ghs, 0.0) - COALESCE(s.switch_gross_ghs, 0.0), 2) AS variance_ghs,
                CASE
                    WHEN ABS(COALESCE(c.core_gross_ghs, 0.0) - COALESCE(s.switch_gross_ghs, 0.0)) < 0.01
                         AND COALESCE(c.core_tx_count, 0) = COALESCE(s.switch_tx_count, 0)
                        THEN 'MATCHED'
                    WHEN ABS(COALESCE(c.core_gross_ghs, 0.0) - COALESCE(s.switch_gross_ghs, 0.0)) <= ?
                        THEN 'MINOR_VARIANCE'
                    ELSE 'BREAK_INVESTIGATE'
                END AS recon_status
            FROM core_settled c
            FULL OUTER JOIN _switch_df s
              ON c.settlement_date = s.settlement_date
             AND c.bank_name = s.bank_name
             AND c.rail = s.rail
            ORDER BY settlement_date DESC, ABS(variance_ghs) DESC, bank_name, rail
            """,
            [cfg_thresholds.recon_minor_variance_ghs],
        ).df()
        conn.unregister("_switch_df")
        _write_duckdb_table(conn, "gold_momo_reconciliation", recon_df)
        recon_df.to_parquet(cfg_paths.gold_dir / "gold_momo_reconciliation.parquet", index=False)
    finally:
        conn.close()

    summary = ETLRunSummary(
        bronze_total=bronze_total,
        silver_valid=len(silver_df),
        quarantined_total=len(quarantine_df),
        vault_records=len(vault_df),
        fraud_alerts=len(fraud_df),
        liquidity_rows=len(liquidity_df),
        reconciliation_rows=len(recon_df),
    )
    logger.info("ETL completed: %s", summary)
    return summary


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s - %(message)s")
    summary = run_medallion_etl()
    print(
        "Medallion ETL complete | "
        f"Bronze={summary.bronze_total}, Silver={summary.silver_valid}, "
        f"Quarantine={summary.quarantined_total}, Vault={summary.vault_records}, "
        f"FraudAlerts={summary.fraud_alerts}, LiquidityRows={summary.liquidity_rows}, "
        f"ReconRows={summary.reconciliation_rows}"
    )


if __name__ == "__main__":
    main()
