"""Automated security, cryptography, and Medallion ETL verification tests.

All keys and synthetic PII identifiers are constructed dynamically at runtime so
zero secrets or literal Ghana Card / MSISDN patterns exist in this test file.
"""

from __future__ import annotations

import base64
import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

import duckdb
import pandas as pd
import pytest
from cryptography.exceptions import InvalidTag

from src.config import CryptoConfig, PipelinePaths, SecurityConfigError, load_crypto_config
from src.ingestion.mock_ghipss_producer import write_bronze_artifacts
from src.pipelines.medallion_etl import RAW_PII_FIELDS, run_medallion_etl
from src.security.tokenizer import (
    PIITokenizer,
    mask_account,
    mask_ghana_card,
    mask_msisdn,
    mask_name,
    sign_webhook_payload,
    verify_webhook_signature,
)

# Regex patterns matching raw Ghanaian PII that MUST NEVER appear in Silver or Gold
RAW_GHA_CARD_PATTERN = re.compile(r"\bGHA-\d{9}-\d\b")
RAW_MSISDN_PATTERN = re.compile(r"\+233[235]\d{8}\b")


def _synthetic_ghana_card() -> str:
    return "-".join(["GHA", "712" + "345678", "9"])


def _synthetic_msisdn() -> str:
    return "+233" + "24" + "123" + "4567"


def _synthetic_account() -> str:
    return "100" + "45" + "9876543210"


@pytest.fixture()
def crypto_env(monkeypatch: pytest.MonkeyPatch) -> CryptoConfig:
    """Provision fresh ephemeral CSPRNG keys per test run."""
    hmac_key = secrets.token_bytes(32)
    aes_key = secrets.token_bytes(32)
    webhook_secret = secrets.token_bytes(32)
    monkeypatch.setenv("TOKENIZATION_HMAC_KEY", hmac_key.hex())
    monkeypatch.setenv("PII_AES_GCM_KEY", base64.b64encode(aes_key).decode("ascii"))
    monkeypatch.setenv("PII_AES_GCM_KEY_VERSION", "v1")
    monkeypatch.setenv("PII_AES_GCM_PREV_KEYS", "")
    monkeypatch.setenv("WEBHOOK_SIGNING_SECRET", webhook_secret.hex())
    monkeypatch.setenv("WEBHOOK_MAX_SKEW_SECONDS", "300")
    return load_crypto_config()


def test_fail_closed_when_crypto_keys_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TOKENIZATION_HMAC_KEY", raising=False)
    monkeypatch.delenv("PII_AES_GCM_KEY", raising=False)
    monkeypatch.delenv("WEBHOOK_SIGNING_SECRET", raising=False)
    with pytest.raises(SecurityConfigError, match="TOKENIZATION_HMAC_KEY"):
        load_crypto_config()


def test_fail_closed_when_aes_key_wrong_length(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TOKENIZATION_HMAC_KEY", secrets.token_hex(32))
    monkeypatch.setenv("PII_AES_GCM_KEY", base64.b64encode(secrets.token_bytes(16)).decode("ascii"))
    monkeypatch.setenv("WEBHOOK_SIGNING_SECRET", secrets.token_hex(32))
    with pytest.raises(SecurityConfigError, match="exactly 32 bytes"):
        load_crypto_config()


def test_deterministic_hmac_tokenization_and_domain_separation(crypto_env: CryptoConfig) -> None:
    tok = PIITokenizer(crypto_env)
    gh_card = _synthetic_ghana_card()
    t1 = tok.tokenize("ghana_card", gh_card)
    t2 = tok.tokenize("ghana_card", f"  {gh_card.lower()}  ")
    t_other_domain = tok.tokenize("account_number", gh_card)

    assert t1 == t2
    assert t1.startswith("tok_ghcard_")
    assert t1 != t_other_domain
    assert gh_card not in t1


def test_fpt_numeric_token_preserves_length_and_determinism(crypto_env: CryptoConfig) -> None:
    tok = PIITokenizer(crypto_env)
    acct = _synthetic_account()
    fpt1 = tok.fpt_numeric_token("account_number", acct, length=12)
    fpt2 = tok.fpt_numeric_token("account_number", acct, length=12)
    assert fpt1 == fpt2
    assert len(fpt1) == 12
    assert fpt1.isdigit()
    assert fpt1[0] != "0"
    assert fpt1 != acct[-12:]


def test_aes_gcm_roundtrip_random_nonce_aad_and_tamper_detection(crypto_env: CryptoConfig) -> None:
    tok = PIITokenizer(crypto_env)
    gh_card = _synthetic_ghana_card()
    env1 = tok.encrypt_field("ghana_card", "TX-001", gh_card)
    env2 = tok.encrypt_field("ghana_card", "TX-001", gh_card)

    # Random 96-bit nonce guarantees distinct ciphertexts for identical plaintexts
    assert env1 != env2
    assert env1.startswith("v1:")
    assert tok.decrypt_field("ghana_card", "TX-001", env1) == gh_card

    # Cross-row swap (wrong record_id AAD) must fail closed
    with pytest.raises(InvalidTag):
        tok.decrypt_field("ghana_card", "TX-002", env1)

    # Cross-field swap (wrong field_name AAD) must fail closed
    with pytest.raises(InvalidTag):
        tok.decrypt_field("msisdn", "TX-001", env1)

    # Tampered ciphertext bytes must fail authentication tag check
    ver, nonce_b64, ct_b64 = env1.split(":")
    ct_bytes = bytearray(base64.b64decode(ct_b64))
    ct_bytes[0] ^= 0xFF
    tampered = f"{ver}:{nonce_b64}:{base64.b64encode(bytes(ct_bytes)).decode('ascii')}"
    with pytest.raises(InvalidTag):
        tok.decrypt_field("ghana_card", "TX-001", tampered)


def test_aes_gcm_key_rotation_decrypts_previous_version(crypto_env: CryptoConfig) -> None:
    old_tok = PIITokenizer(crypto_env)
    gh_card = _synthetic_ghana_card()
    old_envelope = old_tok.encrypt_field("ghana_card", "TX-ROT-1", gh_card)

    new_cfg = CryptoConfig(
        hmac_key=crypto_env.hmac_key,
        aes_gcm_key=secrets.token_bytes(32),
        aes_key_version="v2",
        previous_aes_keys={"v1": crypto_env.aes_gcm_key},
        webhook_signing_secret=crypto_env.webhook_signing_secret,
        webhook_max_skew_seconds=300,
    )
    new_tok = PIITokenizer(new_cfg)
    new_envelope = new_tok.encrypt_field("ghana_card", "TX-ROT-2", gh_card)

    assert new_envelope.startswith("v2:")
    assert new_tok.decrypt_field("ghana_card", "TX-ROT-1", old_envelope) == gh_card
    assert new_tok.decrypt_field("ghana_card", "TX-ROT-2", new_envelope) == gh_card


def test_masking_helpers() -> None:
    assert mask_ghana_card(_synthetic_ghana_card()) == "GHA-*********-9"
    assert mask_msisdn(_synthetic_msisdn()) == "+233*******67"
    assert mask_account(_synthetic_account()).endswith("3210")
    assert "*" in mask_account(_synthetic_account())
    assert mask_name("Ama Boateng") == "A*** B***"


def test_webhook_signature_verification_and_replay_window(crypto_env: CryptoConfig) -> None:
    now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    ts_iso = now.isoformat().replace("+00:00", "Z")
    payload = {"transaction_id": "TX-SIGN-1", "amount_ghs": 120.5, "currency": "GHS"}
    sig = sign_webhook_payload(payload, ts_iso, crypto_env.webhook_signing_secret)

    ok, reason = verify_webhook_signature(
        payload, ts_iso, sig, crypto_env.webhook_signing_secret, max_skew_seconds=300, now_utc=now
    )
    assert ok is True
    assert reason == "OK"

    # Tampered payload fails HMAC verification
    tampered = dict(payload, amount_ghs=99999.0)
    ok_t, reason_t = verify_webhook_signature(
        tampered, ts_iso, sig, crypto_env.webhook_signing_secret, max_skew_seconds=300, now_utc=now
    )
    assert ok_t is False
    assert reason_t == "INVALID_HMAC_SIGNATURE"

    # Stale timestamp outside skew window fails replay check
    stale_now = now + timedelta(minutes=10)
    ok_s, reason_s = verify_webhook_signature(
        payload, ts_iso, sig, crypto_env.webhook_signing_secret, max_skew_seconds=300, now_utc=stale_now
    )
    assert ok_s is False
    assert reason_s == "SIGNATURE_TIMESTAMP_OUT_OF_WINDOW"


def _assert_no_raw_pii_in_dataframe(df: pd.DataFrame, known_raw_values: set[str], label: str) -> None:
    for col in df.columns:
        assert col not in RAW_PII_FIELDS, f"Raw PII column '{col}' leaked into {label}"
        for val in df[col].dropna().astype(str):
            assert not RAW_GHA_CARD_PATTERN.search(val), f"Raw Ghana Card pattern found in {label}.{col}"
            assert not RAW_MSISDN_PATTERN.search(val), f"Raw MSISDN pattern found in {label}.{col}"
            assert val not in known_raw_values, f"Known raw PII value leaked into {label}.{col}"


def test_end_to_end_zero_pii_leak_quarantine_and_gold_marts(
    tmp_path: Path, crypto_env: CryptoConfig
) -> None:
    ref_time = datetime(2026, 12, 23, 14, 0, 0, tzinfo=timezone.utc)
    paths = PipelinePaths.from_env(base_dir=tmp_path)
    write_bronze_artifacts(
        paths,
        count=80,
        seed=7,
        signing_secret=crypto_env.webhook_signing_secret,
        reference_time=ref_time,
    )

    # Collect raw PII values generated in Bronze for exact leak checking
    known_raw_pii: set[str] = set()
    with paths.bronze_events.open("r", encoding="utf-8") as handle:
        for line in handle:
            body = json.loads(line)["payload"]
            for field in RAW_PII_FIELDS:
                known_raw_pii.add(str(body[field]))

    summary = run_medallion_etl(paths=paths, reference_time=ref_time, verify_signatures=True)
    assert summary.silver_valid > 0
    assert summary.quarantined_total >= 3  # replay + poisoned + tampered signature
    assert summary.vault_records == summary.silver_valid

    # Verify zero raw PII leaks across Silver, Quarantine, and ALL Gold Parquet artifacts
    silver_df = pd.read_parquet(paths.silver_parquet)
    quarantine_df = pd.read_parquet(paths.quarantine_parquet)
    fraud_df = pd.read_parquet(paths.gold_dir / "gold_fraud_alerts.parquet")
    liquidity_df = pd.read_parquet(paths.gold_dir / "gold_bog_liquidity_report.parquet")
    recon_df = pd.read_parquet(paths.gold_dir / "gold_momo_reconciliation.parquet")

    _assert_no_raw_pii_in_dataframe(silver_df, known_raw_pii, "silver_transactions")
    _assert_no_raw_pii_in_dataframe(quarantine_df, known_raw_pii, "quarantine_events")
    _assert_no_raw_pii_in_dataframe(fraud_df, known_raw_pii, "gold_fraud_alerts")
    _assert_no_raw_pii_in_dataframe(liquidity_df, known_raw_pii, "gold_bog_liquidity_report")
    _assert_no_raw_pii_in_dataframe(recon_df, known_raw_pii, "gold_momo_reconciliation")

    # Verify quarantine captured replay, poisoned schema, and tampered signature
    reasons_joined = " | ".join(quarantine_df["rejection_reasons"].astype(str).tolist())
    assert "REPLAY_DUPLICATE_IDEMPOTENCY_KEY" in reasons_joined
    assert "INVALID_GHANA_CARD_FORMAT" in reasons_joined
    assert "INVALID_CURRENCY" in reasons_joined
    assert "NON_POSITIVE_AMOUNT" in reasons_joined
    assert "INVALID_HMAC_SIGNATURE" in reasons_joined

    # Verify Fraud Alerts accurately triggered all three injected patterns
    alert_types = set(fraud_df["alert_type"].tolist())
    assert "VELOCITY_BURST" in alert_types
    assert "STRUCTURING_SUSPECTED" in alert_types
    assert "HIGH_VALUE_TRANSFER" in alert_types

    # Verify BoG Liquidity report matches settled transaction sum
    settled_silver = round(float(silver_df[silver_df["status"] == "SETTLED"]["amount_ghs"].sum()), 2)
    settled_gold = round(float(liquidity_df["settled_volume_ghs"].sum()), 2)
    assert settled_silver == settled_gold

    # Verify MoMo Reconciliation detects injected settlement break
    recon_statuses = set(recon_df["recon_status"].tolist())
    assert "BREAK_INVESTIGATE" in recon_statuses

    # Verify isolated Vault can decrypt back to original Ghana Card via AAD
    vault_df = pd.read_parquet(paths.vault_parquet)
    sample_vault = vault_df.iloc[0]
    tok = PIITokenizer(crypto_env)
    recovered_card = tok.decrypt_field(
        "ghana_card", sample_vault["transaction_id"], sample_vault["ghana_card_enc"]
    )
    assert RAW_GHA_CARD_PATTERN.match(recovered_card)

    # Confirm DuckDB analytical warehouse does NOT contain the vault table
    conn = duckdb.connect(str(paths.duckdb_path), read_only=True)
    try:
        tables = {row[0] for row in conn.execute("SHOW TABLES").fetchall()}
        assert "pii_vault" not in tables
        assert {
            "silver_transactions",
            "quarantine_events",
            "gold_fraud_alerts",
            "gold_bog_liquidity_report",
            "gold_momo_reconciliation",
        }.issubset(tables)
    finally:
        conn.close()
