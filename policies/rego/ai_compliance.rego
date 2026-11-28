# Laws N' Lookups — Portable Open Policy Agent (OPA) Rego Policy Bundle
# Evaluates the exact same Policy Decision Point (PDP) input JSON schema
# produced by `compliance/policy_gate.py` (`build_opa_input_document`).

package laws_n_lookups.ai.compliance

import rego.v1

default allow := false

prohibited_phrases := [
    "social scoring of citizens",
    "subliminal behavioral manipulation",
    "untargeted facial recognition scraping",
    "emotion recognition in workplace or school",
]

consent_required_regions := {"EU", "IN", "SG", "KR", "CN"}

deny_reasons contains "kill_switch_engaged" if {
    input.kill_switch_active == true
}

deny_reasons contains "prohibited_ai_practice_detected" if {
    some phrase in prohibited_phrases
    contains(lower(input.prompt), phrase)
}

deny_reasons contains "missing_explicit_purpose_consent" if {
    some r in input.active_jurisdictions
    r in consent_required_regions
    input.contains_personal_data == true
    input.consent_valid != true
}

deny_reasons contains "unverified_agent_identity" if {
    input.is_agent_tool_call == true
    input.agent_signature_valid != true
}

deny_reasons contains "missing_human_oversight_for_high_risk" if {
    input.risk_level == "high"
    input.human_approval_valid != true
}

mutations contains "inject_manifest_ai_disclosure" if {
    count(input.active_jurisdictions) > 0
}

mutations contains "attach_signed_latent_aigc_provenance" if {
    count(input.active_jurisdictions) > 0
}

mutations contains "redact_detected_pii" if {
    input.contains_personal_data == true
}

allow if {
    count(deny_reasons) == 0
}

 allow if {
    input.rollout_mode == "audit"
    not input.kill_switch_active
}
