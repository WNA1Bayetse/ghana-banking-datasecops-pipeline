"""Deterministic HMAC/FPT tokenization, AES-256-GCM encryption, and replay defense.

Implements field-level protection before PII enters the Silver layer:
1. Domain-separated HMAC-SHA256 deterministic tokenization for analytics/joins.
2. Deterministic Format-Preserving Tokenization (FPT) for legacy fixed-length account
   references (production deployments should delegate FF1/FF3-1 FPE to a FIPS 140-3 HSM).
3. AES-256-GCM authenticated encryption with random 96-bit CSPRNG nonces and
   Additional Authenticated Data (AAD) bound to ``field_name|record_id`` to prevent
   cross-field and cross-row ciphertext swapping.
4. Key-versioned envelope format supporting zero-downtime key rotation.
5. Constant-time HMAC-SHA256 webhook signature and timestamp skew verification.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from datetime import datetime, timezone
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.config import CryptoConfig, SecurityConfigError, load_crypto_config

GHANA_CARD_REGEX = re.compile(r"^GHA-\d{9}-\d$")
GHANA_MSISDN_REGEX = re.compile(r"^\+233[235]\d{8}$")


def normalize_pii(field_name: str, value: str) -> str:
    """Normalize PII consistently before hashing/tokenization."""
    cleaned = value.strip()
    if field_name in {"ghana_card", "account_number"}:
        return cleaned.upper().replace(" ", "")
    if field_name == "msisdn":
        return cleaned.replace(" ", "").replace("-", "")
    if field_name == "customer_name":
        return " ".join(cleaned.upper().split())
    return cleaned


def mask_ghana_card(value: str) -> str:
    """Return masked Ghana Card displaying prefix and check digit only."""
    norm = normalize_pii("ghana_card", value)
    if not GHANA_CARD_REGEX.match(norm):
        return "GHA-*********-*"
    return f"GHA-*********-{norm[-1]}"


def mask_msisdn(value: str) -> str:
    """Return masked Ghanaian MSISDN keeping country code and last 2 digits."""
    norm = normalize_pii("msisdn", value)
    if len(norm) < 6:
        return "+233********"
    return f"{norm[:4]}{'*' * (len(norm) - 6)}{norm[-2:]}"


def mask_account(value: str) -> str:
    """Return masked bank account or wallet identifier keeping last 4 characters."""
    norm = normalize_pii("account_number", value)
    if len(norm) <= 4:
        return "*" * len(norm)
    return f"{'*' * (len(norm) - 4)}{norm[-4:]}"


def mask_name(value: str) -> str:
    """Return initials-only display representation of a customer name."""
    parts = normalize_pii("customer_name", value).split()
    if not parts:
        return "***"
    return " ".join(f"{part[0]}***" for part in parts)


def canonical_json(payload: dict[str, Any]) -> str:
    """Serialize payload deterministically for HMAC signing/verification."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sign_webhook_payload(
    payload: dict[str, Any],
    timestamp_iso: str,
    signing_secret: bytes,
) -> str:
    """Compute HMAC-SHA256 webhook signature over timestamp and canonical JSON body."""
    message = f"{timestamp_iso}.{canonical_json(payload)}".encode("utf-8")
    digest = hmac.new(signing_secret, message, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_webhook_signature(
    payload: dict[str, Any],
    timestamp_iso: str,
    signature: str,
    signing_secret: bytes,
    max_skew_seconds: int = 300,
    now_utc: datetime | None = None,
) -> tuple[bool, str]:
    """Verify webhook signature in constant time and reject stale/replayed timestamps."""
    if not timestamp_iso or not signature:
        return False, "MISSING_SIGNATURE_OR_TIMESTAMP"
    try:
        event_ts = datetime.fromisoformat(timestamp_iso.replace("Z", "+00:00"))
        if event_ts.tzinfo is None:
            event_ts = event_ts.replace(tzinfo=timezone.utc)
    except ValueError:
        return False, "INVALID_SIGNATURE_TIMESTAMP"

    reference_time = now_utc or datetime.now(timezone.utc)
    skew = abs((reference_time - event_ts).total_seconds())
    if skew > max_skew_seconds:
        return False, "SIGNATURE_TIMESTAMP_OUT_OF_WINDOW"

    expected = sign_webhook_payload(payload, timestamp_iso, signing_secret)
    if not hmac.compare_digest(expected, signature.strip()):
        return False, "INVALID_HMAC_SIGNATURE"
    return True, "OK"


class PIITokenizer:
    """Handles deterministic tokenization, FPT display tokens, and AES-256-GCM vaulting."""

    _FIELD_PREFIXES = {
        "ghana_card": "tok_ghcard",
        "msisdn": "tok_msisdn",
        "account_number": "tok_acct",
        "customer_name": "tok_name",
    }

    def __init__(self, config: CryptoConfig) -> None:
        self._hmac_key = config.hmac_key
        self._aes_key_version = config.aes_key_version
        self._aes_keys: dict[str, AESGCM] = {
            config.aes_key_version: AESGCM(config.aes_gcm_key)
        }
        for ver, key_bytes in config.previous_aes_keys.items():
            if ver not in self._aes_keys:
                self._aes_keys[ver] = AESGCM(key_bytes)

    @classmethod
    def from_env(cls) -> "PIITokenizer":
        """Construct tokenizer strictly from validated environment variables."""
        return cls(load_crypto_config())

    def tokenize(self, field_name: str, raw_value: str) -> str:
        """Produce a domain-separated deterministic HMAC-SHA256 token."""
        if not raw_value or not isinstance(raw_value, str):
            raise ValueError(f"Cannot tokenize empty or non-string value for '{field_name}'.")
        prefix = self._FIELD_PREFIXES.get(field_name, "tok_pii")
        normalized = normalize_pii(field_name, raw_value)
        message = f"{field_name}:{normalized}".encode("utf-8")
        digest = hmac.new(self._hmac_key, message, hashlib.sha256).hexdigest()
        return f"{prefix}_{digest[:32]}"

    def fpt_numeric_token(self, field_name: str, raw_value: str, length: int = 12) -> str:
        """Generate a deterministic format-preserving numeric surrogate token.

        Uses keyed HMAC-SHA256 mapped onto fixed-length digits so legacy reporting
        schemas expecting numeric account lengths stay compatible without exposing raw digits.
        For PCI-DSS PAN FPE in production, replace with HSM-backed NIST FF1.
        """
        if length < 6 or length > 24:
            raise ValueError("FPT length must be between 6 and 24 digits.")
        normalized = normalize_pii(field_name, raw_value)
        digest = hmac.new(
            self._hmac_key,
            f"fpt:{field_name}:{normalized}".encode("utf-8"),
            hashlib.sha256,
        ).digest()
        numeric_val = int.from_bytes(digest[:16], "big") % (10**length)
        # Preserve non-zero leading digit to resemble real bank account numbers
        formatted = str(numeric_val).zfill(length)
        if formatted[0] == "0":
            formatted = "9" + formatted[1:]
        return formatted

    @staticmethod
    def _build_aad(field_name: str, record_id: str) -> bytes:
        return f"field={field_name}|record_id={record_id}".encode("utf-8")

    def encrypt_field(self, field_name: str, record_id: str, raw_value: str) -> str:
        """Encrypt a single PII value using AES-256-GCM bound to field_name and record_id."""
        if not record_id:
            raise ValueError("record_id is required to bind AES-GCM AAD.")
        nonce = os.urandom(12)  # 96-bit CSPRNG nonce recommended for GCM
        aad = self._build_aad(field_name, record_id)
        aesgcm = self._aes_keys[self._aes_key_version]
        ciphertext = aesgcm.encrypt(nonce, raw_value.encode("utf-8"), aad)
        nonce_b64 = base64.b64encode(nonce).decode("ascii")
        ct_b64 = base64.b64encode(ciphertext).decode("ascii")
        return f"{self._aes_key_version}:{nonce_b64}:{ct_b64}"

    def decrypt_field(self, field_name: str, record_id: str, envelope: str) -> str:
        """Decrypt a key-versioned AES-256-GCM envelope verifying AAD and auth tag."""
        parts = envelope.split(":")
        if len(parts) != 3:
            raise SecurityConfigError("Malformed ciphertext envelope; expected version:nonce:ct.")
        version, nonce_b64, ct_b64 = parts
        aesgcm = self._aes_keys.get(version)
        if aesgcm is None:
            raise SecurityConfigError(f"Unknown encryption key version '{version}'.")
        nonce = base64.b64decode(nonce_b64)
        ciphertext = base64.b64decode(ct_b64)
        aad = self._build_aad(field_name, record_id)
        plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
        return plaintext.decode("utf-8")
