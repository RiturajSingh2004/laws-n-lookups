"""
Laws N' Lookups — Centralized Environment & Runtime Configuration

SECURITY INVARIANT: Never hardcode API keys, cloud account emails, or GCP
project IDs in source files. All sensitive or environment-specific values
default to empty strings and are loaded strictly from gitignored `.env` or
runtime environment variables.
"""

from __future__ import annotations

import os

from dotenv import load_dotenv

load_dotenv()


def _env_bool(name: str, default: bool = False) -> bool:
    val = os.getenv(name)
    if val is None or val.strip() == "":
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(ROOT_DIR, "data")
POLICIES_DIR = os.path.join(ROOT_DIR, "policies")
REPORTS_DIR = os.path.join(ROOT_DIR, "reports")
SITE_DIR = os.path.join(ROOT_DIR, "site")
LOGS_DIR = os.path.join(ROOT_DIR, "logs")

# ── Compliance Jurisdiction & Policy Defaults ───────────────────────
ACTIVE_JURISDICTIONS = [
    j.strip().upper()
    for j in (os.getenv("ACTIVE_JURISDICTIONS") or "EU,IN,US,SG,KR,CN").split(",")
    if j.strip()
]
POLICY_ROLLOUT_MODE = (os.getenv("POLICY_ROLLOUT_MODE") or "enforce").strip().lower()

AGENT_IDENTITY_SECRET = (
    os.getenv("AGENT_IDENTITY_SECRET") or "local-dev-ephemeral-agent-signing-secret"
).strip()
PROVENANCE_SIGNING_SECRET = (
    os.getenv("PROVENANCE_SIGNING_SECRET") or "local-dev-ephemeral-provenance-secret"
).strip()

# ── Optional LLM Provider ───────────────────────────────────────────
LLM_PROVIDER = (os.getenv("LLM_PROVIDER") or "mock").strip().lower()
GEMINI_API_KEY = (os.getenv("GEMINI_API_KEY") or "").strip()
GEMINI_MODEL = (os.getenv("GEMINI_MODEL") or "gemini-4-hydrogen").strip()
OLLAMA_BASE_URL = (os.getenv("OLLAMA_BASE_URL") or "http://localhost:11434").strip()
OLLAMA_MODEL = (os.getenv("OLLAMA_MODEL") or "qwen3.5:9b").strip()
OLLAMA_NUM_GPU = int(os.getenv("OLLAMA_NUM_GPU") or "25")
OLLAMA_NUM_CTX = int(os.getenv("OLLAMA_NUM_CTX") or "2048")
OPENAI_COMPAT_BASE_URL = (os.getenv("OPENAI_COMPAT_BASE_URL") or "http://localhost:8000/v1").strip()
OPENAI_COMPAT_API_KEY = (os.getenv("OPENAI_COMPAT_API_KEY") or "EMPTY").strip()
OPENAI_COMPAT_MODEL = (os.getenv("OPENAI_COMPAT_MODEL") or "local-model").strip()

# ── Optional GCP Cloud Compliance Suite ─────────────────────────────
GCP_ENABLED = _env_bool("GCP_ENABLED", False)
GCP_ACCOUNT = (os.getenv("GCP_ACCOUNT") or "").strip()
GCP_PROJECT_ID = (os.getenv("GCP_PROJECT_ID") or "").strip()
GCP_LOCATION = (os.getenv("GCP_LOCATION") or "us-central1").strip()
GCP_KMS_KEY_RING = (os.getenv("GCP_KMS_KEY_RING") or "").strip()
GCP_KMS_CRYPTO_KEY = (os.getenv("GCP_KMS_CRYPTO_KEY") or "").strip()
GCP_AUDIT_LOG_NAME = (
    os.getenv("GCP_AUDIT_LOG_NAME") or "laws-n-lookups-flight-recorder"
).strip()
GCP_WORM_BUCKET = (os.getenv("GCP_WORM_BUCKET") or "").strip()

# ── Runtime Storage Paths ───────────────────────────────────────────
FLIGHT_RECORDER_LOG_PATH = os.path.join(LOGS_DIR, "merkle_flight_recorder.jsonl")
PRIVACY_DB_PATH = os.path.join(LOGS_DIR, "privacy_ledger.sqlite3")
