"""
Laws N' Lookups — Canonical Regulatory Knowledge Graph & High-Water-Mark Resolver

Loads and validates all 6 jurisdiction profiles (`EU`, `US`, `IN`, `SG`, `KR`, `CN`),
global standards (`NIST_AI_RMF`, `ISO_42001`, `OWASP_AGENTIC`), the 16-control
crosswalk matrix, YAML policy rules, waivers, and system card.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import date
from typing import Any

import jsonschema
import yaml

import config

JURISDICTION_FILES = ("eu.json", "us.json", "in.json", "sg.json", "kr.json", "cn.json")


@dataclass(frozen=True)
class HighWaterMarkProfile:
    active_jurisdictions: tuple[str, ...]
    require_explicit_consent: bool
    require_ai_disclosure: bool
    require_latent_provenance: bool
    audit_retention_days: int
    pii_retention_max_days: int
    incident_report_hours: int
    require_human_oversight_high_risk: bool
    require_local_representative: bool
    policy_bundle_sha256: str


class RegulatoryKnowledgeGraph:
    """Single source of truth for statutory mappings, runtime policy union, and waivers."""

    def __init__(self, data_dir: str | None = None, policies_dir: str | None = None):
        self.data_dir = data_dir or config.DATA_DIR
        self.policies_dir = policies_dir or config.POLICIES_DIR
        self.schema = self._load_json(os.path.join(self.data_dir, "schema", "jurisdiction_schema.json"))
        self.jurisdictions: dict[str, dict[str, Any]] = {}
        for fname in JURISDICTION_FILES:
            doc = self._load_json(os.path.join(self.data_dir, "jurisdictions", fname))
            jsonschema.validate(instance=doc, schema=self.schema)
            self.jurisdictions[doc["code"]] = doc

        self.standards = self._load_json(
            os.path.join(self.data_dir, "standards", "global_standards.json")
        )["standards"]
        self.controls_doc = self._load_yaml(os.path.join(self.data_dir, "controls_matrix.yaml"))
        self.controls: list[dict[str, Any]] = self.controls_doc["controls"]
        self.controls_by_id: dict[str, dict[str, Any]] = {c["id"]: c for c in self.controls}
        self.policy_profiles = self._load_yaml(
            os.path.join(self.policies_dir, "jurisdiction_profiles.yaml")
        )
        self.waivers_doc = self._load_yaml(os.path.join(self.policies_dir, "waivers.yaml"))
        self.system_card = self._load_yaml(os.path.join(self.policies_dir, "system_card.yaml"))

    @staticmethod
    def _load_json(path: str) -> dict[str, Any]:
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    @staticmethod
    def _load_yaml(path: str) -> dict[str, Any]:
        with open(path, encoding="utf-8") as f:
            return yaml.safe_load(f)

    def compute_policy_bundle_hash(self, active_codes: list[str] | tuple[str, ...]) -> str:
        norm_codes = sorted({c.strip().upper() for c in active_codes if c.strip()})
        bundle = {
            "active_jurisdictions": norm_codes,
            "policy_profiles": self.policy_profiles,
            "jurisdiction_defaults": {
                c: self.jurisdictions[c]["runtime_defaults"]
                for c in norm_codes
                if c in self.jurisdictions
            },
        }
        canonical = json.dumps(bundle, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def resolve_high_water_mark(self, active_codes: list[str] | None = None) -> HighWaterMarkProfile:
        """Compute the strictest union of obligations across all selected jurisdictions."""
        codes = [c.strip().upper() for c in (active_codes or config.ACTIVE_JURISDICTIONS) if c.strip()]
        valid = [c for c in codes if c in self.jurisdictions]
        if not valid:
            raise ValueError(
                f"No valid jurisdictions in {codes}. Supported: {sorted(self.jurisdictions)}"
            )

        defs = [self.jurisdictions[c]["runtime_defaults"] for c in valid]
        return HighWaterMarkProfile(
            active_jurisdictions=tuple(sorted(set(valid))),
            require_explicit_consent=any(d["require_explicit_consent"] for d in defs),
            require_ai_disclosure=any(d["require_ai_disclosure"] for d in defs),
            require_latent_provenance=any(d["require_latent_provenance"] for d in defs),
            audit_retention_days=max(int(d["audit_retention_days"]) for d in defs),
            pii_retention_max_days=min(int(d["pii_retention_max_days"]) for d in defs),
            incident_report_hours=min(int(d["incident_report_hours"]) for d in defs),
            require_human_oversight_high_risk=any(
                d["require_human_oversight_high_risk"] for d in defs
            ),
            require_local_representative=any(d["require_local_representative"] for d in defs),
            policy_bundle_sha256=self.compute_policy_bundle_hash(valid),
        )

    def evaluate_waivers(self, reference_date: date | None = None) -> dict[str, dict[str, Any]]:
        """Return waiver status keyed by `control_id`, flagging expired waivers."""
        today = reference_date or date.today()
        out: dict[str, dict[str, Any]] = {}
        for w in self.waivers_doc.get("waivers", []):
            exp = date.fromisoformat(str(w["expires_on"]))
            out[w["control_id"]] = {
                **w,
                "is_expired": exp < today,
                "days_remaining": (exp - today).days,
            }
        return out
