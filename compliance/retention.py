"""
Laws N' Lookups — Jurisdiction-Scoped TTL Retention & Verifiable Purge Scheduler

Enforces:
  1. Maximum PII retention ceiling (`min(pii_retention_max_days)` across active regions)
     by crypto-shredding subjects whose records exceed the retention TTL.
  2. Minimum non-PII security audit log retention floor (`max(audit_retention_days)`,
     e.g., 180 days EU AI Act Art. 19 / CERT-In / China Cybersecurity Law, 365 days KR).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from compliance.crypto_shredder import CryptoShredder
from compliance.knowledge_graph import HighWaterMarkProfile


def enforce_retention_schedule(
    shredder: CryptoShredder,
    profile: HighWaterMarkProfile,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Purge (crypto-shred) subject PII older than `profile.pii_retention_max_days`."""
    ref_now = now_utc or datetime.now(UTC)
    cutoff = ref_now - timedelta(days=profile.pii_retention_max_days)
    cutoff_iso = cutoff.isoformat()

    with shredder._lock:
        rows = shredder._conn.execute(
            """
            SELECT DISTINCT r.subject_id
            FROM encrypted_subject_records r
            JOIN subject_keys k ON r.subject_id = k.subject_id
            WHERE r.created_utc < ? AND k.shredded_utc IS NULL AND k.wrapped_dek_b64 IS NOT NULL
            """,
            (cutoff_iso,),
        ).fetchall()
        expired_subjects = [r[0] for r in rows]

    receipts = [shredder.shred_subject(sub_id) for sub_id in expired_subjects]
    return {
        "evaluated_utc": ref_now.isoformat(),
        "pii_retention_max_days": profile.pii_retention_max_days,
        "audit_log_retention_floor_days": profile.audit_retention_days,
        "cutoff_utc": cutoff_iso,
        "subjects_purged_count": len(receipts),
        "shred_receipts": receipts,
    }
