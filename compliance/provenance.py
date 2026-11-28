"""
Laws N' Lookups — Manifest AI Disclosure & Signed Latent AIGC Provenance Engine

Satisfies multi-jurisdictional synthetic-content transparency & watermarking rules:
  - EU AI Act Art. 50(1)–(4): human disclosure + machine-readable detectable provenance
  - US California SB 942: manifest disclosure + latent metadata + free public verification tool
  - South Korea AI Basic Act Art. 31: prior generative AI notice + synthetic output labeling
  - China CAC Labeling Measures (2025) & GB 45438-2025: explicit visible notice + implicit `AIGC` metadata
  - Singapore IMDA GenAI / Agentic AI: C2PA-aligned cryptographic content provenance
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime
from typing import Any

import config


def apply_manifest_disclosure(text: str, jurisdictions: list[str] | tuple[str, ...]) -> str:
    """Mutate response text with human-readable AI generation disclosure if not already present."""
    badge = f"[AI-Generated Output | Governed Jurisdictions: {', '.join(jurisdictions)}]"
    if badge in text:
        return text
    return f"{text}\n\n---\n{badge}"


def sign_latent_provenance(
    content: str,
    model_id: str,
    provider_id: str = "LawsNLookups-Gateway",
    jurisdictions: list[str] | tuple[str, ...] = ("EU", "US", "IN", "SG", "KR", "CN"),
    secret: str | None = None,
) -> dict[str, Any]:
    """Create an HMAC-SHA256 signed latent provenance & GB 45438-2025 `AIGC` envelope."""
    signing_key = (secret or config.PROVENANCE_SIGNING_SECRET).encode("utf-8")
    content_sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest()
    issued_utc = datetime.now(UTC).isoformat()
    trace_id = "AIGC-" + hashlib.sha256(f"{content_sha256}:{issued_utc}".encode()).hexdigest()[:16].upper()

    payload = {
        "schema": "laws_n_lookups.c2pa.aigc.v1",
        "trace_id": trace_id,
        "provider_id": provider_id,
        "model_id": model_id,
        "issued_utc": issued_utc,
        "content_sha256": content_sha256,
        "jurisdictions": list(jurisdictions),
        "AIGC": {
            "Label": "1",
            "ContentProducer": provider_id,
            "ProduceID": trace_id,
            "ReservedCode1": content_sha256[:32],
        },
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(signing_key, canonical, hashlib.sha256).hexdigest()
    return {**payload, "signature_hmac_sha256": sig}


def verify_latent_provenance(
    content: str,
    envelope: dict[str, Any],
    secret: str | None = None,
) -> dict[str, Any]:
    """Public verification detector (California SB 942 § 22757.2 / EU Art. 50(2))."""
    signing_key = (secret or config.PROVENANCE_SIGNING_SECRET).encode("utf-8")
    provided_sig = str(envelope.get("signature_hmac_sha256", ""))
    unsigned = {k: v for k, v in envelope.items() if k != "signature_hmac_sha256"}
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected_sig = hmac.new(signing_key, canonical, hashlib.sha256).hexdigest()

    sig_valid = hmac.compare_digest(provided_sig, expected_sig)
    actual_content_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
    hash_matches = actual_content_hash == envelope.get("content_sha256")

    return {
        "authentic_ai_provenance": bool(sig_valid and hash_matches),
        "signature_valid": sig_valid,
        "content_unmodified": hash_matches,
        "model_id": envelope.get("model_id"),
        "issued_utc": envelope.get("issued_utc"),
        "trace_id": envelope.get("trace_id"),
    }
