"""Environment-driven configuration with fail-closed security validation.

All cryptographic material is loaded strictly from environment variables.
No default keys or secrets exist anywhere in this codebase.
"""

from __future__ import annotations

import base64
import binascii
import os
from dataclasses import dataclass
from pathlib import Path


class SecurityConfigError(ValueError):
    """Raised when required cryptographic or security configuration is missing or weak."""


def _require_hex_key(env_name: str, min_bytes: int = 32) -> bytes:
    raw = os.environ.get(env_name, "").strip()
    if not raw:
        raise SecurityConfigError(
            f"Missing required environment variable '{env_name}'. "
            "Generate a CSPRNG key and export it before running the pipeline."
        )
    try:
        key_bytes = bytes.fromhex(raw)
    except ValueError as exc:
        raise SecurityConfigError(
            f"Environment variable '{env_name}' must be valid hexadecimal."
        ) from exc
    if len(key_bytes) < min_bytes:
        raise SecurityConfigError(
            f"Environment variable '{env_name}' must decode to at least {min_bytes} bytes "
            f"(got {len(key_bytes)} bytes)."
        )
    return key_bytes


def _require_aes256_key(env_name: str) -> bytes:
    raw = os.environ.get(env_name, "").strip()
    if not raw:
        raise SecurityConfigError(
            f"Missing required environment variable '{env_name}'. "
            "Export a base64-encoded 32-byte key for AES-256-GCM encryption."
        )
    try:
        key_bytes = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SecurityConfigError(
            f"Environment variable '{env_name}' must be valid base64."
        ) from exc
    if len(key_bytes) != 32:
        raise SecurityConfigError(
            f"Environment variable '{env_name}' must decode to exactly 32 bytes for AES-256-GCM "
            f"(got {len(key_bytes)} bytes)."
        )
    return key_bytes


def _parse_previous_aes_keys(env_name: str = "PII_AES_GCM_PREV_KEYS") -> dict[str, bytes]:
    raw = os.environ.get(env_name, "").strip()
    if not raw:
        return {}
    keys: dict[str, bytes] = {}
    for entry in raw.split(","):
        item = entry.strip()
        if not item:
            continue
        if ":" not in item:
            raise SecurityConfigError(
                f"Invalid entry in '{env_name}'. Expected 'version:base64_32byte_key'."
            )
        version, b64_key = item.split(":", 1)
        version = version.strip()
        try:
            key_bytes = base64.b64decode(b64_key.strip(), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise SecurityConfigError(
                f"Invalid base64 key for version '{version}' in '{env_name}'."
            ) from exc
        if len(key_bytes) != 32:
            raise SecurityConfigError(
                f"Key version '{version}' in '{env_name}' must be exactly 32 bytes."
            )
        keys[version] = key_bytes
    return keys


@dataclass(frozen=True)
class CryptoConfig:
    """Cryptographic keys and rotation metadata loaded strictly from env vars."""

    hmac_key: bytes
    aes_gcm_key: bytes
    aes_key_version: str
    previous_aes_keys: dict[str, bytes]
    webhook_signing_secret: bytes
    webhook_max_skew_seconds: int


@dataclass(frozen=True)
class PipelinePaths:
    """Local Medallion lakehouse paths (all gitignored under data/)."""

    base_dir: Path
    bronze_events: Path
    bronze_switch_settlement: Path
    quarantine_parquet: Path
    vault_parquet: Path
    silver_parquet: Path
    gold_dir: Path
    duckdb_path: Path

    @classmethod
    def from_env(cls, base_dir: Path | None = None) -> "PipelinePaths":
        root = base_dir or Path(os.environ.get("DATA_DIR", "data"))
        duckdb_path = (
            root / "warehouse" / "ghana_banking.duckdb"
            if base_dir is not None
            else Path(os.environ.get("DUCKDB_PATH", str(root / "warehouse" / "ghana_banking.duckdb")))
        )
        return cls(
            base_dir=root,
            bronze_events=root / "bronze" / "ghipss_momo_events.jsonl",
            bronze_switch_settlement=root / "bronze" / "switch_settlement.jsonl",
            quarantine_parquet=root / "quarantine" / "quarantined_events.parquet",
            vault_parquet=root / "vault" / "pii_vault.parquet",
            silver_parquet=root / "silver" / "silver_transactions.parquet",
            gold_dir=root / "gold",
            duckdb_path=duckdb_path,
        )

    def ensure_dirs(self) -> None:
        self.bronze_events.parent.mkdir(parents=True, exist_ok=True)
        self.quarantine_parquet.parent.mkdir(parents=True, exist_ok=True)
        self.vault_parquet.parent.mkdir(parents=True, exist_ok=True)
        self.silver_parquet.parent.mkdir(parents=True, exist_ok=True)
        self.gold_dir.mkdir(parents=True, exist_ok=True)
        self.duckdb_path.parent.mkdir(parents=True, exist_ok=True)


@dataclass(frozen=True)
class FraudThresholds:
    """Configurable AML/CTF and velocity anomaly thresholds in GHS."""

    velocity_window_minutes: int = 5
    velocity_max_tx_count: int = 4
    velocity_max_amount_ghs: float = 25000.0
    structuring_report_threshold_ghs: float = 10000.0
    structuring_window_hours: int = 24
    structuring_min_tx_count: int = 3
    high_value_threshold_ghs: float = 50000.0
    off_hours_amount_ghs: float = 5000.0
    recon_minor_variance_ghs: float = 50.0

    @classmethod
    def from_env(cls) -> "FraudThresholds":
        return cls(
            velocity_window_minutes=int(os.environ.get("FRAUD_VELOCITY_WINDOW_MINUTES", "5")),
            velocity_max_tx_count=int(os.environ.get("FRAUD_VELOCITY_MAX_TX_COUNT", "4")),
            velocity_max_amount_ghs=float(os.environ.get("FRAUD_VELOCITY_MAX_AMOUNT_GHS", "25000.0")),
            structuring_report_threshold_ghs=float(
                os.environ.get("FRAUD_STRUCTURING_REPORT_THRESHOLD_GHS", "10000.0")
            ),
            structuring_window_hours=int(os.environ.get("FRAUD_STRUCTURING_WINDOW_HOURS", "24")),
            high_value_threshold_ghs=float(os.environ.get("FRAUD_HIGH_VALUE_THRESHOLD_GHS", "50000.0")),
            recon_minor_variance_ghs=float(os.environ.get("RECON_MINOR_VARIANCE_GHS", "50.0")),
        )


def load_crypto_config() -> CryptoConfig:
    """Load and validate all required cryptographic keys from environment variables."""
    hmac_key = _require_hex_key("TOKENIZATION_HMAC_KEY", min_bytes=32)
    aes_key = _require_aes256_key("PII_AES_GCM_KEY")
    version = os.environ.get("PII_AES_GCM_KEY_VERSION", "v1").strip() or "v1"
    prev_keys = _parse_previous_aes_keys("PII_AES_GCM_PREV_KEYS")
    webhook_secret = _require_hex_key("WEBHOOK_SIGNING_SECRET", min_bytes=32)
    skew = int(os.environ.get("WEBHOOK_MAX_SKEW_SECONDS", "300"))
    return CryptoConfig(
        hmac_key=hmac_key,
        aes_gcm_key=aes_key,
        aes_key_version=version,
        previous_aes_keys=prev_keys,
        webhook_signing_secret=webhook_secret,
        webhook_max_skew_seconds=skew,
    )


def load_webhook_secret() -> tuple[bytes, int]:
    """Load webhook signing secret and max timestamp skew from environment."""
    return (
        _require_hex_key("WEBHOOK_SIGNING_SECRET", min_bytes=32),
        int(os.environ.get("WEBHOOK_MAX_SKEW_SECONDS", "300")),
    )
