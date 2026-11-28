"""
Laws N' Lookups — Policy-Versioned Merkle + SHA-256 Flight Recorder & OCSF Exporter

Combines:
  1. Append-only SHA-256 linear hash chaining (`prev_hash` -> `event_hash`)
  2. Binary Merkle Tree root computation & cryptographic O(log N) inclusion proofs
  3. Policy-versioned attribution (`agent_id`, `policy_bundle_sha256`, `active_jurisdictions`)
  4. Open Cybersecurity Schema Framework (OCSF v1.1) SIEM JSONL export
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import UTC, datetime
from typing import Any

import config

GENESIS_HASH = "0" * 64
_META_LOCK = threading.Lock()
_PATH_LOCKS: dict[str, threading.Lock] = {}


def _get_lock(path: str) -> threading.Lock:
    norm = os.path.abspath(path)
    with _META_LOCK:
        if norm not in _PATH_LOCKS:
            _PATH_LOCKS[norm] = threading.Lock()
        return _PATH_LOCKS[norm]


def _hash_leaf(event_hash: str) -> str:
    return hashlib.sha256(f"leaf:{event_hash}".encode()).hexdigest()


def _hash_pair(left: str, right: str) -> str:
    return hashlib.sha256(f"node:{left}:{right}".encode()).hexdigest()


def compute_merkle_root(event_hashes: list[str]) -> str:
    """Compute deterministic binary Merkle root over ordered `event_hash` leaves."""
    if not event_hashes:
        return GENESIS_HASH
    level = [_hash_leaf(h) for h in event_hashes]
    while len(level) > 1:
        nxt: list[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(_hash_pair(left, right))
        level = nxt
    return level[0]


def generate_inclusion_proof(event_hashes: list[str], index: int) -> list[dict[str, str]]:
    """Generate O(log N) sibling proof for leaf at `index`."""
    if index < 0 or index >= len(event_hashes):
        raise IndexError(f"Leaf index {index} out of range for {len(event_hashes)} events.")
    level = [_hash_leaf(h) for h in event_hashes]
    idx = index
    proof: list[dict[str, str]] = []
    while len(level) > 1:
        if idx % 2 == 0:
            sib = level[idx + 1] if idx + 1 < len(level) else level[idx]
            proof.append({"position": "right", "hash": sib})
        else:
            sib = level[idx - 1]
            proof.append({"position": "left", "hash": sib})
        nxt: list[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(_hash_pair(left, right))
        level = nxt
        idx //= 2
    return proof


def verify_inclusion_proof(event_hash: str, proof: list[dict[str, str]], expected_root: str) -> bool:
    cur = _hash_leaf(event_hash)
    for step in proof:
        cur = (
            _hash_pair(cur, step["hash"])
            if step["position"] == "right"
            else _hash_pair(step["hash"], cur)
        )
    return cur == expected_root


class MerkleFlightRecorder:
    """Tamper-evident SHA-256 hash-chained & Merkle-provable compliance Flight Recorder."""

    def __init__(self, log_path: str | None = None):
        self.log_path = log_path or config.FLIGHT_RECORDER_LOG_PATH
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
        self._lock = _get_lock(self.log_path)

    def _read_tail_hash(self) -> str:
        if not os.path.isfile(self.log_path):
            return GENESIS_HASH
        last = ""
        with open(self.log_path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = line
        if not last:
            return GENESIS_HASH
        return json.loads(last).get("event_hash", GENESIS_HASH)

    @staticmethod
    def _compute_event_hash(prev_hash: str, payload: dict[str, Any]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(f"{prev_hash}:{canonical}".encode()).hexdigest()

    def record(
        self,
        event_type: str,
        agent_id: str,
        policy_bundle_sha256: str,
        active_jurisdictions: list[str] | tuple[str, ...],
        verdict: str,
        details: dict[str, Any],
    ) -> dict[str, Any]:
        with self._lock:
            prev_hash = self._read_tail_hash()
            payload = {
                "timestamp_utc": datetime.now(UTC).isoformat(),
                "event_type": event_type,
                "agent_id": agent_id,
                "policy_bundle_sha256": policy_bundle_sha256,
                "active_jurisdictions": list(active_jurisdictions),
                "verdict": verdict,
                "details": details,
            }
            ev_hash = self._compute_event_hash(prev_hash, payload)
            entry = {
                **payload,
                "prev_hash": prev_hash,
                "event_hash": ev_hash,
            }
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            return entry

    def load_entries(self) -> list[dict[str, Any]]:
        if not os.path.isfile(self.log_path):
            return []
        with open(self.log_path, encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]

    def verify_integrity(self) -> dict[str, Any]:
        entries = self.load_entries()
        if not entries:
            return {
                "verified": True,
                "records_checked": 0,
                "merkle_root": GENESIS_HASH,
                "status": "empty_log",
            }

        expected_prev = GENESIS_HASH
        event_hashes: list[str] = []
        for idx, rec in enumerate(entries, start=1):
            if rec.get("prev_hash") != expected_prev:
                return {
                    "verified": False,
                    "records_checked": idx,
                    "merkle_root": None,
                    "status": f"prev_hash_mismatch_at_line_{idx}",
                }
            payload = {
                "timestamp_utc": rec["timestamp_utc"],
                "event_type": rec["event_type"],
                "agent_id": rec["agent_id"],
                "policy_bundle_sha256": rec["policy_bundle_sha256"],
                "active_jurisdictions": rec["active_jurisdictions"],
                "verdict": rec["verdict"],
                "details": rec["details"],
            }
            computed = self._compute_event_hash(expected_prev, payload)
            if rec.get("event_hash") != computed:
                return {
                    "verified": False,
                    "records_checked": idx,
                    "merkle_root": None,
                    "status": f"event_hash_tampered_at_line_{idx}",
                }
            expected_prev = computed
            event_hashes.append(computed)

        return {
            "verified": True,
            "records_checked": len(entries),
            "merkle_root": compute_merkle_root(event_hashes),
            "tail_event_hash": event_hashes[-1],
            "status": "verified_ok",
        }

    def export_ocsf_jsonl(self, out_path: str) -> int:
        """Export Flight Recorder events in Open Cybersecurity Schema Framework (OCSF v1.1) format."""
        entries = self.load_entries()
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        severity_map = {"ALLOW": 1, "MUTATE": 2, "AUDIT_WARN": 3, "DENY": 4, "KILL_SWITCH": 5}
        with open(out_path, "w", encoding="utf-8") as f:
            for e in entries:
                ocsf_record = {
                    "class_uid": 6003,
                    "class_name": "API Activity / AI Governance Decision",
                    "category_uid": 6,
                    "category_name": "Application Activity",
                    "severity_id": severity_map.get(e["verdict"], 2),
                    "time": e["timestamp_utc"],
                    "activity_name": e["event_type"],
                    "disposition": e["verdict"],
                    "actor": {"app_uid": e["agent_id"]},
                    "compliance": {
                        "standards": e["active_jurisdictions"],
                        "policy_bundle_sha256": e["policy_bundle_sha256"],
                    },
                    "unmapped": e["details"],
                    " observables": [{"name": "event_hash", "value": e["event_hash"]}],
                }
                f.write(json.dumps(ocsf_record, ensure_ascii=False) + "\n")
        return len(entries)
