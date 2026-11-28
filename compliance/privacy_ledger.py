"""
Laws N' Lookups — Verifiable Consent, Purpose-Limitation & DSAR Lifecycle Engine

Implements statutory Data Principal / Data Subject rights across:
  - India DPDP Act 2023 Sec. 5–7, 11–13 (Notice, Consent, Withdrawal, Access, Erasure)
  - EU GDPR Art. 6, 7, 15, 16, 17, 20
  - Singapore PDPA Sec. 13–18, 21–22
  - South Korea PIPA Art. 15, 35–37
  - China PIPL Art. 13–15, 44–47
  - US CCPA/CPRA § 1798.100–105
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import threading
from datetime import UTC, datetime
from typing import Any

import config
from compliance.crypto_shredder import CryptoShredder


class PrivacyConsentLedger:
    """Manages explicit purpose-scoped consent artifacts and DSAR workflows."""

    def __init__(self, db_path: str | None = None, shredder: CryptoShredder | None = None):
        self.db_path = db_path or config.PRIVACY_DB_PATH
        if self.db_path != ":memory:":
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.shredder = shredder or CryptoShredder(db_path=self.db_path)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS consent_grants (
                    consent_id TEXT PRIMARY KEY,
                    subject_id TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    notice_version TEXT NOT NULL,
                    language_code TEXT NOT NULL,
                    jurisdiction TEXT NOT NULL,
                    granted_utc TEXT NOT NULL,
                    withdrawn_utc TEXT
                );
                CREATE TABLE IF NOT EXISTS subject_appeals (
                    ticket_id TEXT PRIMARY KEY,
                    subject_id TEXT NOT NULL,
                    decision_ref TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL,
                    sla_hours INTEGER NOT NULL,
                    created_utc TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def grant_consent(
        self,
        subject_id: str,
        purpose: str,
        notice_version: str = "2026.11-v1",
        language_code: str = "en",
        jurisdiction: str = "GLOBAL",
    ) -> dict[str, Any]:
        now_iso = datetime.now(UTC).isoformat()
        seed = f"{subject_id}:{purpose}:{notice_version}:{now_iso}"
        consent_id = "CNS-" + hashlib.sha256(seed.encode()).hexdigest()[:16].upper()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO consent_grants
                (consent_id, subject_id, purpose, notice_version, language_code, jurisdiction, granted_utc, withdrawn_utc)
                VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (consent_id, subject_id, purpose, notice_version, language_code, jurisdiction, now_iso),
            )
            self._conn.commit()
        return {
            "consent_id": consent_id,
            "subject_id": subject_id,
            "purpose": purpose,
            "notice_version": notice_version,
            "language_code": language_code,
            "jurisdiction": jurisdiction,
            "granted_utc": now_iso,
        }

    def has_valid_consent(self, subject_id: str, purpose: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT 1 FROM consent_grants
                WHERE subject_id = ? AND purpose = ? AND withdrawn_utc IS NULL
                LIMIT 1
                """,
                (subject_id, purpose),
            ).fetchone()
            return row is not None

    def withdraw_consent(self, subject_id: str, purpose: str | None = None, erase_data: bool = True) -> dict[str, Any]:
        now_iso = datetime.now(UTC).isoformat()
        with self._lock:
            if purpose:
                cur = self._conn.execute(
                    "UPDATE consent_grants SET withdrawn_utc = ? WHERE subject_id = ? AND purpose = ? AND withdrawn_utc IS NULL",
                    (now_iso, subject_id, purpose),
                )
            else:
                cur = self._conn.execute(
                    "UPDATE consent_grants SET withdrawn_utc = ? WHERE subject_id = ? AND withdrawn_utc IS NULL",
                    (now_iso, subject_id),
                )
            self._conn.commit()
            revoked = cur.rowcount

        shred_receipt = self.shredder.shred_subject(subject_id) if erase_data else None
        return {
            "subject_id": subject_id,
            "purpose": purpose or "*",
            "consents_withdrawn": revoked,
            "withdrawn_utc": now_iso,
            "crypto_shred_receipt": shred_receipt,
        }

    def dsar_access_export(self, subject_id: str) -> dict[str, Any]:
        with self._lock:
            consents = self._conn.execute(
                """
                SELECT consent_id, purpose, notice_version, language_code, jurisdiction, granted_utc, withdrawn_utc
                FROM consent_grants WHERE subject_id = ? ORDER BY granted_utc ASC
                """,
                (subject_id,),
            ).fetchall()
        consent_list = [
            {
                "consent_id": r[0],
                "purpose": r[1],
                "notice_version": r[2],
                "language_code": r[3],
                "jurisdiction": r[4],
                "granted_utc": r[5],
                "withdrawn_utc": r[6],
            }
            for r in consents
        ]
        shredded = self.shredder.is_shredded(subject_id)
        records = [] if shredded else self.shredder.decrypt_subject_records(subject_id)
        return {
            "subject_id": subject_id,
            "exported_utc": datetime.now(UTC).isoformat(),
            "is_cryptographically_erased": shredded,
            "consents": consent_list,
            "decrypted_records": records,
        }

    def dsar_erase(self, subject_id: str) -> dict[str, Any]:
        return self.withdraw_consent(subject_id=subject_id, purpose=None, erase_data=True)

    def submit_human_appeal(
        self, subject_id: str, decision_ref: str, reason: str, sla_hours: int = 72
    ) -> dict[str, Any]:
        now_iso = datetime.now(UTC).isoformat()
        ticket_id = (
            "APL-"
            + hashlib.sha256(f"{subject_id}:{decision_ref}:{now_iso}".encode()).hexdigest()[:12].upper()
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO subject_appeals
                (ticket_id, subject_id, decision_ref, reason, status, sla_hours, created_utc)
                VALUES (?, ?, ?, ?, 'PENDING_HUMAN_REVIEW', ?, ?)
                """,
                (ticket_id, subject_id, decision_ref, reason, sla_hours, now_iso),
            )
            self._conn.commit()
        return {
            "ticket_id": ticket_id,
            "subject_id": subject_id,
            "decision_ref": decision_ref,
            "status": "PENDING_HUMAN_REVIEW",
            "sla_hours": sla_hours,
            "created_utc": now_iso,
        }
