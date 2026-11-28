"""
Laws N' Lookups — Shift-Left Static AI Manifest & Policy Compliance Scanner

Scans AI system cards, policy profiles, waiver expiry dates, OPA Rego bundles,
and container hygiene rules pre-deployment, emitting GitHub Code Scanning
compatible SARIF 2.1.0 (`reports/compliance.sarif`).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from datetime import date
from typing import Any

import yaml

import config

SECRET_PAT = re.compile(r"(?:AIza[0-9A-Za-z_\-]{20,}|sk-[A-Za-z0-9]{20,})")


@dataclass
class ScanFinding:
    rule_id: str
    control_id: str
    severity: str  # "error" | "warning" | "note"
    passed: bool
    file_path: str
    message: str
    remediation: str


def scan_repository(
    repo_root: str | None = None, reference_date: date | None = None
) -> list[ScanFinding]:
    root = repo_root or config.ROOT_DIR
    today = reference_date or date.today()
    findings: list[ScanFinding] = []

    sc_rel = "policies/system_card.yaml"
    sc_path = os.path.join(root, sc_rel)
    sc: dict[str, Any] = {}
    if os.path.isfile(sc_path):
        with open(sc_path, encoding="utf-8") as f:
            sc = yaml.safe_load(f) or {}
        has_sections = all(
            k in sc
            for k in (
                "intended_uses",
                "out_of_scope_prohibited_uses",
                "privacy_and_retention",
                "transparency_and_oversight",
            )
        )
        findings.append(
            ScanFinding(
                rule_id="SCAN-001",
                control_id="CTL-DOC-01",
                severity="error",
                passed=has_sections,
                file_path=sc_rel,
                message=(
                    "System card defines intended uses, prohibited uses, privacy, and oversight."
                    if has_sections
                    else "System card is missing required EU Annex IV / ISO 42001 sections."
                ),
                remediation="Populate `intended_uses`, `out_of_scope_prohibited_uses`, `privacy_and_retention`, and `transparency_and_oversight` in `policies/system_card.yaml`.",
            )
        )
    else:
        findings.append(
            ScanFinding(
                rule_id="SCAN-001",
                control_id="CTL-DOC-01",
                severity="error",
                passed=False,
                file_path=sc_rel,
                message="Missing `policies/system_card.yaml` deployment manifest.",
                remediation="Create `policies/system_card.yaml` documenting model scope and compliance controls.",
            )
        )

    priv = sc.get("privacy_and_retention", {})
    pii_days = int(priv.get("pii_retention_max_days", 9999))
    audit_days = int(priv.get("audit_log_retention_days", 0))
    ttl_ok = pii_days <= 90 and audit_days >= 180
    findings.append(
        ScanFinding(
            rule_id="SCAN-002",
            control_id="CTL-RET-01",
            severity="error",
            passed=ttl_ok,
            file_path=sc_rel,
            message=(
                f"Retention bounds compliant (PII max={pii_days}d <= 90d, Audit floor={audit_days}d >= 180d)."
                if ttl_ok
                else f"Retention bounds non-compliant (PII max={pii_days}d, Audit floor={audit_days}d)."
            ),
            remediation="Set `pii_retention_max_days <= 90` and `audit_log_retention_days >= 180`.",
        )
    )

    trans = sc.get("transparency_and_oversight", {})
    trans_ok = bool(trans.get("ai_disclosure_enabled")) and bool(trans.get("latent_provenance_signing"))
    findings.append(
        ScanFinding(
            rule_id="SCAN-003",
            control_id="CTL-TRANS-02",
            severity="error",
            passed=trans_ok,
            file_path=sc_rel,
            message=(
                "Manifest AI disclosure and signed latent provenance enabled."
                if trans_ok
                else "AI disclosure or latent provenance signing disabled in system card."
            ),
            remediation="Enable `ai_disclosure_enabled: true` and `latent_provenance_signing: true` for EU Art. 50 / CA SB 942 / CN GB 45438.",
        )
    )

    shred_ok = bool(priv.get("crypto_shredding_enabled")) and bool(priv.get("dsar_endpoint_enabled"))
    findings.append(
        ScanFinding(
            rule_id="SCAN-004",
            control_id="CTL-PRIV-03",
            severity="error",
            passed=shred_ok,
            file_path=sc_rel,
            message=(
                "Per-subject crypto-shredding and DSAR endpoints enabled."
                if shred_ok
                else "Crypto-shredding or DSAR endpoint disabled."
            ),
            remediation="Enable `crypto_shredding_enabled: true` and `dsar_endpoint_enabled: true`.",
        )
    )

    # Waiver expiration check
    wv_rel = "policies/waivers.yaml"
    wv_path = os.path.join(root, wv_rel)
    expired_ids: list[str] = []
    if os.path.isfile(wv_path):
        with open(wv_path, encoding="utf-8") as f:
            wv_doc = yaml.safe_load(f) or {}
        for w in wv_doc.get("waivers", []):
            exp = date.fromisoformat(str(w["expires_on"]))
            if exp < today:
                expired_ids.append(f"{w['waiver_id']}({w['control_id']})")
    findings.append(
        ScanFinding(
            rule_id="SCAN-005",
            control_id="CTL-GOV-01",
            severity="error",
            passed=len(expired_ids) == 0,
            file_path=wv_rel,
            message=(
                "Zero expired compliance waivers."
                if not expired_ids
                else f"Expired compliance waivers detected: {', '.join(expired_ids)}"
            ),
            remediation="Remediate the underlying control or renew executive approval in `policies/waivers.yaml`.",
        )
    )

    # Portable OPA Rego check
    rego_rel = "policies/rego/ai_compliance.rego"
    rego_path = os.path.join(root, rego_rel)
    rego_ok = False
    if os.path.isfile(rego_path):
        with open(rego_path, encoding="utf-8") as f:
            txt = f.read()
        rego_ok = "package laws_n_lookups.ai.compliance" in txt and "deny_reasons" in txt
    findings.append(
        ScanFinding(
            rule_id="SCAN-006",
            control_id="CTL-GOV-01",
            severity="error",
            passed=rego_ok,
            file_path=rego_rel,
            message=(
                "Portable OPA Rego bundle present and defines `deny_reasons`."
                if rego_ok
                else "Missing or incomplete `policies/rego/ai_compliance.rego`."
            ),
            remediation="Maintain `policies/rego/ai_compliance.rego` synchronized with YAML policy rules.",
        )
    )

    # Container `.dockerignore` secret protection check
    di_rel = ".dockerignore"
    di_path = os.path.join(root, di_rel)
    di_ok = False
    if os.path.isfile(di_path):
        with open(di_path, encoding="utf-8") as f:
            di_lines = {ln.strip() for ln in f if ln.strip() and not ln.startswith("#")}
        di_ok = ".env" in di_lines
    findings.append(
        ScanFinding(
            rule_id="SCAN-007",
            control_id="CTL-SEC-01",
            severity="error",
            passed=di_ok,
            file_path=di_rel,
            message=(
                "`.dockerignore` excludes `.env` secrets from container image layers."
                if di_ok
                else "`.dockerignore` missing `.env` exclusion."
            ),
            remediation="Add `.env` and `.env.*` to `.dockerignore`.",
        )
    )

    # Policy YAML secret leak check
    pol_dir = os.path.join(root, "policies")
    leaked_in: list[str] = []
    if os.path.isdir(pol_dir):
        for dirpath, _, filenames in os.walk(pol_dir):
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                with open(full, encoding="utf-8", errors="ignore") as f:
                    if SECRET_PAT.search(f.read()):
                        leaked_in.append(os.path.relpath(full, root))
    findings.append(
        ScanFinding(
            rule_id="SCAN-008",
            control_id="CTL-SEC-01",
            severity="error",
            passed=len(leaked_in) == 0,
            file_path="policies/",
            message=(
                "Zero hardcoded API secrets found in policy manifests."
                if not leaked_in
                else f"Potential hardcoded secret in: {', '.join(leaked_in)}"
            ),
            remediation="Move all credentials exclusively to gitignored `.env` or Secret Manager.",
        )
    )

    return findings


def build_sarif_report(findings: list[ScanFinding]) -> dict[str, Any]:
    """Build GitHub Code Scanning compatible SARIF 2.1.0 JSON document."""
    rules = []
    results = []
    for f in findings:
        rules.append(
            {
                "id": f.rule_id,
                "name": f.control_id,
                "shortDescription": {"text": f.message},
                "help": {"text": f.remediation},
                "properties": {"tags": ["ai-compliance", f.control_id]},
            }
        )
        if not f.passed:
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": f.severity,
                    "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file_path.replace("\\", "/")},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LawsNLookups-Manifest-Scanner",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/RiturajSingh2004/laws-n-lookups",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Laws N' Lookups Shift-Left Compliance Manifest Scanner")
    parser.add_argument("--root", default=config.ROOT_DIR, help="Repository root to scan")
    parser.add_argument(
        "--sarif-out",
        default=os.path.join(config.REPORTS_DIR, "compliance.sarif"),
        help="Output SARIF 2.1.0 path",
    )
    parser.add_argument("--json-out", default="", help="Optional JSON summary output path")
    args = parser.parse_args()

    findings = scan_repository(repo_root=args.root)
    sarif = build_sarif_report(findings)
    os.makedirs(os.path.dirname(args.sarif_out), exist_ok=True)
    with open(args.sarif_out, "w", encoding="utf-8") as f:
        json.dump(sarif, f, indent=2)

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump([asdict(x) for x in findings], f, indent=2)

    passed = sum(1 for x in findings if x.passed)
    failed = len(findings) - passed
    print(
        f"[Laws N' Lookups Shift-Left Scan] passed={passed}/{len(findings)} | failed={failed} | sarif={args.sarif_out}"
    )
    for item in findings:
        icon = "PASS" if item.passed else "FAIL"
        print(f"  [{icon}] {item.rule_id} ({item.control_id}) -> {item.message}")

    if failed > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
