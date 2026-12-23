"""Synthetic GhIPSS Instant Pay (GIP) & MoMo Interoperability Event Producer.

Generates realistic Ghanaian banking and Mobile Money settlement events at runtime
(so zero literal Ghana Card numbers or MSISDNs are ever committed to source control).

Includes deterministic injected scenarios for testing DataSecOps controls:
- Velocity burst anomaly (rapid transfers inside a 5-minute rolling window)
- Structuring / smurfing anomaly (transfers just under GHS 10,000 summing above threshold)
- High-value transfer (single transfer >= GHS 50,000)
- Replay attack / duplicate idempotency_key
- Schema-poisoned malformed event (routed to quarantine DLQ)
- Tampered webhook HMAC signature event (routed to quarantine DLQ)
- MoMo switch settlement variance breaks (surfaced in gold_momo_reconciliation)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import struct
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from src.config import PipelinePaths, load_webhook_secret
from src.security.tokenizer import sign_webhook_payload

logger = logging.getLogger(__name__)

BANKS: list[tuple[str, str]] = [
    ("GCB Bank", "GH040100"),
    ("Ecobank Ghana", "GH130100"),
    ("Fidelity Bank Ghana", "GH240100"),
]

RAILS = ["GIP", "MTN_MOMO", "TELECEL_CASH", "ATMONEY"]
TX_TYPES = ["P2P", "MERCHANT_PAY", "BANK_TO_WALLET", "WALLET_TO_BANK", "BILL_PAY", "CASH_OUT"]
CHANNELS = ["USSD", "MOBILE_APP", "API", "AGENT_POS"]
REGIONS = ["ACCRA", "KUMASI", "TAKORADI", "TAMALE", "CAPE_COAST", "TEMA"]

FIRST_NAMES = [
    "Kwame", "Abena", "Kofi", "Ama", "Yaw", "Akosua", "Kojo", "Efua",
    "Kwabena", "Adwoa", "Nana", "Esi", "Mensah", "Afia", "Selorm", "Dzifa",
]
LAST_NAMES = [
    "Mensah", "Osei", "Boateng", "Owusu", "Appiah", "Asante", "Adjei", "Tetteh",
    "Agyman", "Amoah", "Nkrumah", "Quartey", "Baffour", "Darko", "Sarpong", "Koomson",
]
MSISDN_PREFIXES = {
    "MTN_MOMO": ["24", "54", "55", "59"],
    "TELECEL_CASH": ["20", "50"],
    "ATMONEY": ["27", "57", "26"],
    "GIP": ["24", "20", "27", "54"],
}


class DeterministicPRNG:
    """SHA-256 counter-mode deterministic generator for reproducible synthetic datasets.

    Avoids stdlib ``random`` so static analysis (Bandit B311) stays clean without
    suppressions. Strictly for synthetic test data — never used for cryptographic keys.
    """

    def __init__(self, seed: int) -> None:
        self._seed = seed.to_bytes(8, "big", signed=False)
        self._counter = 0

    def _next_uint64(self) -> int:
        block = self._seed + self._counter.to_bytes(8, "big", signed=False)
        self._counter += 1
        digest = hashlib.sha256(block).digest()
        return struct.unpack(">Q", digest[:8])[0]

    def randint(self, low: int, high: int) -> int:
        return low + (self._next_uint64() % (high - low + 1))

    def uniform(self, low: float, high: float) -> float:
        fraction = self._next_uint64() / float(1 << 64)
        return round(low + fraction * (high - low), 2)

    def choice(self, seq: list[Any]) -> Any:
        return seq[self._next_uint64() % len(seq)]


@dataclass(frozen=True)
class SyntheticCustomer:
    ghana_card: str
    msisdn: str
    account_number: str
    customer_name: str
    bank_name: str
    bank_code: str


def _make_ghana_card(rng: DeterministicPRNG) -> str:
    digits = "".join(str(rng.randint(0, 9)) for _ in range(9))
    # Weighted mod-10 check digit for realistic structure
    total = sum(int(ch) * (idx + 1) for idx, ch in enumerate(digits))
    check = total % 10
    return f"GHA-{digits}-{check}"


def _make_msisdn(rng: DeterministicPRNG, rail: str) -> str:
    prefix = rng.choice(MSISDN_PREFIXES[rail])
    suffix = "".join(str(rng.randint(0, 9)) for _ in range(7))
    return f"+233{prefix}{suffix}"


def _make_account(rng: DeterministicPRNG, bank_code: str) -> str:
    branch = f"{rng.randint(10, 99)}"
    body = "".join(str(rng.randint(0, 9)) for _ in range(10))
    return f"{bank_code[-3:]}{branch}{body}"


def _build_customer_pool(rng: DeterministicPRNG, size: int = 35) -> list[SyntheticCustomer]:
    pool: list[SyntheticCustomer] = []
    for _ in range(size):
        bank_name, bank_code = rng.choice(BANKS)
        rail = rng.choice(RAILS)
        pool.append(
            SyntheticCustomer(
                ghana_card=_make_ghana_card(rng),
                msisdn=_make_msisdn(rng, rail),
                account_number=_make_account(rng, bank_code),
                customer_name=f"{rng.choice(FIRST_NAMES)} {rng.choice(LAST_NAMES)}",
                bank_name=bank_name,
                bank_code=bank_code,
            )
        )
    return pool


def _calculate_fee(rail: str, amount_ghs: float) -> float:
    if rail == "GIP":
        return round(min(max(amount_ghs * 0.0025, 0.50), 15.00), 2)
    return round(min(max(amount_ghs * 0.0075, 0.50), 20.00), 2)


def _wrap_signed_envelope(
    payload: dict[str, Any],
    signing_secret: bytes,
    sent_ts: datetime,
    tamper_signature: bool = False,
) -> dict[str, Any]:
    ts_iso = sent_ts.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    sig = sign_webhook_payload(payload, ts_iso, signing_secret)
    if tamper_signature:
        sig = sig[:-4] + ("0000" if not sig.endswith("0000") else "ffff")
    return {
        "headers": {
            "X-GhIPSS-Signature": sig,
            "X-GhIPSS-Timestamp": ts_iso,
        },
        "payload": payload,
    }


def _make_tx_payload(
    tx_id: str,
    customer: SyntheticCustomer,
    rail: str,
    tx_type: str,
    amount_ghs: float,
    event_ts: datetime,
    channel: str,
    status: str,
    region: str,
    merchant_id: str,
    idempotency_key: str,
    device_id: str,
) -> dict[str, Any]:
    return {
        "transaction_id": tx_id,
        "idempotency_key": idempotency_key,
        "event_timestamp": event_ts.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "settlement_date": event_ts.date().isoformat(),
        "bank_name": customer.bank_name,
        "bank_code": customer.bank_code,
        "rail": rail,
        "transaction_type": tx_type,
        "channel": channel,
        "status": status,
        "amount_ghs": round(amount_ghs, 2),
        "fee_ghs": _calculate_fee(rail, amount_ghs),
        "currency": "GHS",
        "merchant_id": merchant_id,
        "device_id": device_id,
        "ip_region": region,
        "ghana_card": customer.ghana_card,
        "msisdn": customer.msisdn,
        "account_number": customer.account_number,
        "customer_name": customer.customer_name,
    }


def generate_synthetic_batch(
    count: int = 120,
    seed: int = 42,
    signing_secret: bytes | None = None,
    reference_time: datetime | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Generate signed Bronze transaction envelopes and switch settlement records."""
    secret = signing_secret
    if secret is None:
        secret, _ = load_webhook_secret()

    now = (reference_time or datetime.now(timezone.utc)).replace(microsecond=0)
    rng = DeterministicPRNG(seed)
    customers = _build_customer_pool(rng, size=max(20, count // 4))
    envelopes: list[dict[str, Any]] = []
    normal_payloads: list[dict[str, Any]] = []

    seq = 1
    for _ in range(count):
        cust = rng.choice(customers)
        rail = rng.choice(RAILS)
        tx_type = rng.choice(TX_TYPES)
        channel = rng.choice(CHANNELS)
        region = rng.choice(REGIONS)
        status_roll = rng.randint(1, 100)
        if status_roll <= 88:
            status = "SETTLED"
        elif status_roll <= 94:
            status = "PENDING"
        elif status_roll <= 98:
            status = "REVERSED"
        else:
            status = "FAILED"
        amount = rng.uniform(25.0, 2400.0)
        minutes_ago = rng.randint(10, 60 * 18)
        event_ts = now - timedelta(minutes=minutes_ago)
        tx_id = f"TX-GH-{event_ts.strftime('%Y%m%d')}-{seq:05d}"
        idem_key = f"IDEM-{hashlib.sha256(tx_id.encode()).hexdigest()[:16]}"
        merchant_id = f"MCH-{rng.randint(1000, 9999)}" if tx_type == "MERCHANT_PAY" else "NA_P2P"
        device_id = f"DEV-{rng.randint(10000, 99999)}"

        payload = _make_tx_payload(
            tx_id, cust, rail, tx_type, amount, event_ts,
            channel, status, region, merchant_id, idem_key, device_id,
        )
        envelopes.append(_wrap_signed_envelope(payload, secret, now))
        normal_payloads.append(payload)
        seq += 1

    # Scenario 1: Velocity burst (5 rapid transfers in 3 minutes from same customer)
    vel_cust = customers[0]
    vel_start = now - timedelta(minutes=120)
    for i in range(5):
        event_ts = vel_start + timedelta(seconds=i * 35)
        tx_id = f"TX-GH-{event_ts.strftime('%Y%m%d')}-{seq:05d}"
        payload = _make_tx_payload(
            tx_id, vel_cust, "MTN_MOMO", "WALLET_TO_BANK", 6200.0 + (i * 150.0),
            event_ts, "MOBILE_APP", "SETTLED", "ACCRA", "NA_P2P",
            f"IDEM-VEL-{i:04d}-{seed}", f"DEV-VEL-{seed}",
        )
        envelopes.append(_wrap_signed_envelope(payload, secret, now))
        normal_payloads.append(payload)
        seq += 1

    # Scenario 2: Structuring / smurfing (3 transfers just below GHS 10,000 inside 6 hours)
    str_cust = customers[1]
    str_start = now - timedelta(hours=6)
    for i, amt in enumerate([9800.0, 9650.0, 9900.0]):
        event_ts = str_start + timedelta(minutes=i * 70)
        tx_id = f"TX-GH-{event_ts.strftime('%Y%m%d')}-{seq:05d}"
        payload = _make_tx_payload(
            tx_id, str_cust, "GIP", "P2P", amt,
            event_ts, "API", "SETTLED", "KUMASI", "NA_P2P",
            f"IDEM-STR-{i:04d}-{seed}", f"DEV-STR-{seed}",
        )
        envelopes.append(_wrap_signed_envelope(payload, secret, now))
        normal_payloads.append(payload)
        seq += 1

    # Scenario 3: Single high-value transfer (>= GHS 50,000)
    hv_cust = customers[2]
    hv_ts = now - timedelta(minutes=45)
    hv_tx_id = f"TX-GH-{hv_ts.strftime('%Y%m%d')}-{seq:05d}"
    hv_payload = _make_tx_payload(
        hv_tx_id, hv_cust, "GIP", "BANK_TO_WALLET", 75000.0,
        hv_ts, "API", "SETTLED", "ACCRA", "MCH-CORP-001",
        f"IDEM-HV-{seed}", f"DEV-HV-{seed}",
    )
    envelopes.append(_wrap_signed_envelope(hv_payload, secret, now))
    normal_payloads.append(hv_payload)
    seq += 1

    # Scenario 4: Replay attack (duplicate idempotency_key)
    replay_payload = dict(hv_payload)
    replay_payload["transaction_id"] = f"TX-GH-{hv_ts.strftime('%Y%m%d')}-{seq:05d}"
    envelopes.append(_wrap_signed_envelope(replay_payload, secret, now))
    seq += 1

    # Scenario 5: Schema-poisoned record (negative amount + invalid Ghana Card + wrong currency)
    poisoned_payload = dict(normal_payloads[0])
    poisoned_payload["transaction_id"] = f"TX-GH-POISON-{seq:05d}"
    poisoned_payload["idempotency_key"] = f"IDEM-POISON-{seed}"
    poisoned_payload["amount_ghs"] = -500.0
    poisoned_payload["currency"] = "USD"
    poisoned_payload["ghana_card"] = "INVALID-ID-FORMAT"
    envelopes.append(_wrap_signed_envelope(poisoned_payload, secret, now))
    seq += 1

    # Scenario 6: Tampered webhook HMAC signature
    tampered_payload = dict(normal_payloads[1])
    tampered_payload["transaction_id"] = f"TX-GH-TAMPER-{seq:05d}"
    tampered_payload["idempotency_key"] = f"IDEM-TAMPER-{seed}"
    tampered_payload["amount_ghs"] = 12345.67
    envelopes.append(_wrap_signed_envelope(tampered_payload, secret, now, tamper_signature=True))

    # Build partner/switch settlement extract with intentional variance breaks for reconciliation
    buckets: dict[tuple[str, str, str], dict[str, Any]] = {}
    for p in normal_payloads:
        if p["status"] != "SETTLED":
            continue
        key = (p["settlement_date"], p["bank_name"], p["rail"])
        entry = buckets.setdefault(
            key,
            {
                "settlement_date": p["settlement_date"],
                "bank_name": p["bank_name"],
                "rail": p["rail"],
                "switch_tx_count": 0,
                "switch_gross_ghs": 0.0,
                "currency": "GHS",
            },
        )
        entry["switch_tx_count"] += 1
        entry["switch_gross_ghs"] = round(entry["switch_gross_ghs"] + float(p["amount_ghs"]), 2)

    switch_records = list(buckets.values())
    if switch_records:
        # Inject one minor variance and one material break for recon testing
        switch_records[0]["switch_gross_ghs"] = round(switch_records[0]["switch_gross_ghs"] - 18.50, 2)
    if len(switch_records) > 1:
        switch_records[1]["switch_gross_ghs"] = round(switch_records[1]["switch_gross_ghs"] - 4250.00, 2)
        switch_records[1]["switch_tx_count"] = max(0, switch_records[1]["switch_tx_count"] - 1)

    return envelopes, switch_records


def write_bronze_artifacts(
    paths: PipelinePaths,
    count: int = 120,
    seed: int = 42,
    signing_secret: bytes | None = None,
    reference_time: datetime | None = None,
) -> tuple[int, int]:
    """Generate and persist Bronze JSONL event and switch settlement files."""
    paths.ensure_dirs()
    envelopes, switch_records = generate_synthetic_batch(
        count=count,
        seed=seed,
        signing_secret=signing_secret,
        reference_time=reference_time,
    )
    with paths.bronze_events.open("w", encoding="utf-8") as handle:
        for env in envelopes:
            handle.write(json.dumps(env, ensure_ascii=True) + "\n")

    with paths.bronze_switch_settlement.open("w", encoding="utf-8") as handle:
        for rec in switch_records:
            handle.write(json.dumps(rec, ensure_ascii=True) + "\n")

    logger.info(
        "Wrote %d signed Bronze events to %s and %d switch settlement records to %s",
        len(envelopes),
        paths.bronze_events,
        len(switch_records),
        paths.bronze_switch_settlement,
    )
    return len(envelopes), len(switch_records)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s - %(message)s")
    parser = argparse.ArgumentParser(description="Generate synthetic Ghanaian GIP & MoMo Bronze events.")
    parser.add_argument("--count", type=int, default=120, help="Number of baseline transactions to emit.")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic seed for reproducibility.")
    args = parser.parse_args()

    paths = PipelinePaths.from_env()
    ev_count, sw_count = write_bronze_artifacts(paths, count=args.count, seed=args.seed)
    print(f"Generated {ev_count} Bronze events and {sw_count} switch settlement records under {paths.base_dir}/bronze.")


if __name__ == "__main__":
    main()
