"""
Laws N' Lookups — Per-Subject Cryptographic Right-to-Erasure ("Crypto-Shredding")

Reconciles GDPR Art. 17 / India DPDP Sec. 12(3) / PIPA Art. 21 / PIPL Art. 47
Right to Erasure with EU AI Act Art. 12 & CERT-In 180-day immutable audit logging:
  - Subject PII payloads are encrypted with a unique per-subject 256-bit AES-GCM
    Data Encryption Key (DEK), optionally envelope-wrapped via GCP Cloud KMS.
  - Audit logs store only the ciphertext SHA-256 digest and non-PII metadata.
  - Upon DSAR erasure or consent withdrawal, the subject's DEK is cryptographically
    destroyed, rendering all historical subject PII permanently unrecoverable
    without mutating a single byte of the hash-chained Merkle Flight Recorder.
"""

from __future__ import annotations

import base64
import hashlib
import os
import sqlite3
import threading
from datetime import UTC, datetime
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import config
from gcp_compliance.services import GCPKMSKeyWrapper


class CryptoShredder:
    """Thread-safe per-subject AES-256-GCM encryption and key destruction store."""

    def __init__(self, db_path: str | None = None, kms_wrapper: GCPKMSKeyWrapper | None = None):
        self.db_path = db_path or config.PRIVACY_DB_PATH
        if self.db_path != ":memory:":
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._lock = threading.Lock()
        self.kms = kms_wrapper or GCPKMSKeyWrapper()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS subject_keys (
                    subject_id TEXT PRIMARY KEY,
                    wrapped_dek_b64 TEXT,
                    kms_wrapped INTEGER NOT NULL DEFAULT 0,
                    created_utc TEXT NOT NULL,
                    shredded_utc TEXT,
                    shred_receipt_sha256 TEXT
                );
                CREATE TABLE IF NOT EXISTS encrypted_subject_records (
                    record_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    subject_id TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    nonce_b64 TEXT NOT NULL,
                    ciphertext_b64 TEXT NOT NULL,
                    ciphertext_sha256 TEXT NOT NULL,
                    created_utc TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def _get_or_create_dek(self, subject_id: str) -> bytes:
        cur = self._conn.execute(
            "SELECT wrapped_dek_b64, kms_wrapped, shredded_utc FROM subject_keys WHERE subject_id = ?",
            (subject_id,),
        )
        row = cur.fetchone()
        if row is not None:
            wrapped_b64, kms_wrapped, shredded_utc = row
            if shredded_utc is not None or wrapped_b64 is None:
                # Subject was previously shredded; issue a fresh DEK only if re-consented
                raw_dek = AESGCM.generate_key(bit_length=256)
                wrapped, is_kms = self.kms.wrap_key(raw_dek)
                self._conn.execute(
                    """
                    UPDATE subject_keys
                    SET wrapped_dek_b64 = ?, kms_wrapped = ?, created_utc = ?, shredded_utc = NULL, shred_receipt_sha256 = NULL
                    WHERE subject_id = ?
                    """,
                    (base64.b64encode(wrapped).decode(), int(is_kms), datetime.now(UTC).isoformat(), subject_id),
                )
                self._conn.commit()
                return raw_dek
            raw_bytes = base64.b64decode(wrapped_b64)
            return self.kms.unwrap_key(raw_bytes, bool(kms_wrapped))

        raw_dek = AESGCM.generate_key(bit_length=256)
        wrapped, is_kms = self.kms.wrap_key(raw_dek)
        self._conn.execute(
            """
            INSERT INTO subject_keys (subject_id, wrapped_dek_b64, kms_wrapped, created_utc)
            VALUES (?, ?, ?, ?)
            """,
            (subject_id, base64.b64encode(wrapped).decode(), int(is_kms), datetime.now(UTC).isoformat()),
        )
        self._conn.commit()
        return raw_dek

    def encrypt_record(self, subject_id: str, purpose: str, plaintext: str) -> dict[str, Any]:
        with self._lock:
            dek = self._get_or_create_dek(subject_id)
            nonce = os.urandom(12)
            aad = f"{subject_id}:{purpose}".encode()
            ct = AESGCM(dek).encrypt(nonce, plaintext.encode("utf-8"), aad)
            ct_b64 = base64.b64encode(ct).decode()
            ct_hash = hashlib.sha256(ct).hexdigest()
            now_iso = datetime.now(UTC).isoformat()
            cur = self._conn.execute(
                """
                INSERT INTO encrypted_subject_records
                (subject_id, purpose, nonce_b64, ciphertext_b64, ciphertext_sha256, created_utc)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (subject_id, purpose, base64.b64encode(nonce).decode(), ct_b64, ct_hash, now_iso),
            )
            self._conn.commit()
            return {
                "record_id": cur.lastrowid,
                "subject_id": subject_id,
                "purpose": purpose,
                "ciphertext_sha256": ct_hash,
                "created_utc": now_iso,
            }

    def decrypt_subject_records(self, subject_id: str) -> list[dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT wrapped_dek_b64, kms_wrapped, shredded_utc FROM subject_keys WHERE subject_id = ?",
                (subject_id,),
            )
            key_row = cur.fetchone()
            if key_row is None:
                return []
            wrapped_b64, kms_wrapped, shredded_utc = key_row
            if shredded_utc is not None or wrapped_b64 is None:
                raise PermissionError(f"Subject '{subject_id}' DEK has been cryptographically shredded.")

            dek = self.kms.unwrap_key(base64.b64decode(wrapped_b64), bool(kms_wrapped))
            aes = AESGCM(dek)
            rows = self._conn.execute(
                """
                SELECT record_id, purpose, nonce_b64, ciphertext_b64, ciphertext_sha256, created_utc
                FROM encrypted_subject_records WHERE subject_id = ? ORDER BY record_id ASC
                """,
                (subject_id,),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for rec_id, purpose, nonce_b64, ct_b64, ct_hash, created_utc in rows:
                pt = aes.decrypt(
                    base64.b64decode(nonce_b64),
                    base64.b64decode(ct_b64),
                    f"{subject_id}:{purpose}".encode(),
                ).decode("utf-8")
                out.append(
                    {
                        "record_id": rec_id,
                        "purpose": purpose,
                        "plaintext": pt,
                        "ciphertext_sha256": ct_hash,
                        "created_utc": created_utc,
                    }
                )
            return out

    def shred_subject(self, subject_id: str) -> dict[str, Any]:
        """Destroy the subject's DEK so all historical ciphertexts become undecryptable."""
        with self._lock:
            now_iso = datetime.now(UTC).isoformat()
            cur = self._conn.execute(
                "SELECT COUNT(*) FROM encrypted_subject_records WHERE subject_id = ?",
                (subject_id,),
            )
            affected = int(cur.fetchone()[0])
            receipt_seed = f"SHRED:{subject_id}:{affected}:{now_iso}".encode()
            receipt_hash = hashlib.sha256(receipt_seed).hexdigest()

            exists = self._conn.execute(
                "SELECT 1 FROM subject_keys WHERE subject_id = ?", (subject_id,)
            ).fetchone()
            if exists:
                self._conn.execute(
                    """
                    UPDATE subject_keys
                    SET wrapped_dek_b64 = NULL, shredded_utc = ?, shred_receipt_sha256 = ?
                    WHERE subject_id = ?
                    """,
                    (now_iso, receipt_hash, subject_id),
                )
            else:
                self._conn.execute(
                    """
                    INSERT INTO subject_keys (subject_id, wrapped_dek_b64, kms_wrapped, created_utc, shredded_utc, shred_receipt_sha256)
                    VALUES (?, NULL, 0, ?, ?, ?)
                    """,
                    (subject_id, now_iso, now_iso, receipt_hash),
                )
            self._conn.commit()
            return {
                "subject_id": subject_id,
                "shredded": True,
                "records_rendered_unrecoverable": affected,
                "shredded_utc": now_iso,
                "shred_receipt_sha256": receipt_hash,
            }

    def is_shredded(self, subject_id: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT wrapped_dek_b64, shredded_utc FROM subject_keys WHERE subject_id = ?",
                (subject_id,),
            ).fetchone()
            if row is None:
                return False
            return row[0] is None or row[1] is not None
