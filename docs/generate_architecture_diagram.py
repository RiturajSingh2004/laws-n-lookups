"""
Laws N' Lookups — Programmatic 300-DPI System Architecture Diagram Generator

Renders `system_architecture_diagram.png` cleanly at 300 DPI using matplotlib
vector primitives (zero hardcoded cloud project/account identifiers).
"""

from __future__ import annotations

import os
import sys

import matplotlib.patches as mpatches
import matplotlib.pyplot as plt

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config


def _box(
    ax: plt.Axes,
    x: float,
    y: float,
    w: float,
    h: float,
    title: str,
    subtitle: str,
    face: str,
    edge: str,
    title_color: str = "#F8FAFC",
    sub_color: str = "#CBD5E1",
) -> None:
    rect = mpatches.FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.012,rounding_size=0.018",
        facecolor=face,
        edgecolor=edge,
        linewidth=1.8,
    )
    ax.add_patch(rect)
    ax.text(
        x + w / 2,
        y + h * 0.64,
        title,
        ha="center",
        va="center",
        fontsize=9.2,
        fontweight="bold",
        color=title_color,
    )
    ax.text(
        x + w / 2,
        y + h * 0.28,
        subtitle,
        ha="center",
        va="center",
        fontsize=7.5,
        color=sub_color,
    )


def _zone(ax: plt.Axes, x: float, y: float, w: float, h: float, label: str, edge: str) -> None:
    rect = mpatches.FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.01,rounding_size=0.02",
        facecolor="#0F172A",
        edgecolor=edge,
        linewidth=1.5,
        linestyle="--",
        alpha=0.92,
    )
    ax.add_patch(rect)
    ax.text(
        x + 0.015,
        y + h - 0.024,
        label,
        ha="left",
        va="top",
        fontsize=9.5,
        fontweight="bold",
        color=edge,
    )


def _arrow(ax: plt.Axes, x1: float, y1: float, x2: float, y2: float, color: str = "#38BDF8") -> None:
    ax.annotate(
        "",
        xy=(x2, y2),
        xytext=(x1, y1),
        arrowprops={"arrowstyle": "-|>,head_width=0.35,head_length=0.55", "color": color, "lw": 1.6},
    )


def generate_diagram(out_path: str | None = None) -> str:
    target = out_path or os.path.join(config.ROOT_DIR, "system_architecture_diagram.png")
    fig, ax = plt.subplots(figsize=(15, 9), dpi=300)
    fig.patch.set_facecolor("#090D1A")
    ax.set_facecolor("#090D1A")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    ax.text(
        0.5,
        0.968,
        "Laws N' Lookups — Global AI Policy Comparator & Compliance-by-Design Architecture",
        ha="center",
        va="center",
        fontsize=14,
        fontweight="bold",
        color="#F8FAFC",
    )
    ax.text(
        0.5,
        0.936,
        "Cross-Jurisdictional Policy-as-Code (US · EU · KR · CN · IN · SG)  |  AES-256-GCM Crypto-Shredding  |  Merkle Flight Recorder  |  OSCAL · SARIF · OCSF",
        ha="center",
        va="center",
        fontsize=9,
        color="#94A3B8",
    )

    # Zone 1: Weekly Regulatory Tracker & Free Comparator
    _zone(ax, 0.02, 0.68, 0.96, 0.22, "ZONE 1 — Free Weekly Regulatory Feed Tracker & Laws N' Lookups Web App ($0/mo)", "#38BDF8")
    _box(ax, 0.04, 0.70, 0.20, 0.13, "6 Official Gov Feeds", "US FedReg · EU AI Office · IN PIB\nSG IMDA · KR MSIT · CN CAC/OECD", "#172554", "#38BDF8")
    _box(ax, 0.28, 0.70, 0.20, 0.13, "Weekly GitHub Cron", "SHA-256 Diff & Dedupe\nuv run lnl-sync", "#172554", "#38BDF8")
    _box(ax, 0.52, 0.70, 0.21, 0.13, "Canonical Knowledge Graph", "6 JSON Schemas + 16 Controls\nHigh-Water-Mark Union", "#1E1B4B", "#818CF8")
    _box(ax, 0.77, 0.70, 0.19, 0.13, "Laws N' Lookups Web UI", "12-Dim Comparator · Crosswalk\nReadiness Calc & Weekly Radar", "#064E3B", "#34D399")
    _arrow(ax, 0.252, 0.765, 0.268, 0.765)
    _arrow(ax, 0.492, 0.765, 0.508, 0.765)
    _arrow(ax, 0.742, 0.765, 0.758, 0.765, "#34D399")

    # Zone 2: Shift-Left Pre-Deploy Gate
    _zone(ax, 0.02, 0.35, 0.26, 0.29, "ZONE 2 — Shift-Left CI Gate", "#F59E0B")
    _box(ax, 0.04, 0.48, 0.22, 0.085, "Manifest & Waiver Scanner", "lnl-scan -> SARIF 2.1.0", "#451A03", "#F59E0B")
    _box(ax, 0.04, 0.37, 0.22, 0.085, "Portable OPA Rego Bundle", "ai_compliance.rego + YAML", "#451A03", "#F59E0B")

    # Zone 3: Runtime Compliance-by-Design Control Plane
    _zone(ax, 0.31, 0.35, 0.67, 0.29, "ZONE 3 — Runtime Compliance-by-Design Gateway (FastAPI + Multi-Provider LLM)", "#A78BFA")
    _box(ax, 0.33, 0.48, 0.19, 0.085, "Policy Decision Point", "Enforce/Audit · Validate/Mutate\nPII Redactor + Art. 5 Block", "#2E1065", "#A78BFA")
    _box(ax, 0.55, 0.48, 0.19, 0.085, "Consent & Crypto-Shredder", "Purpose Ledger + DSAR Export\nPer-Subject AES-256-GCM DEK", "#2E1065", "#A78BFA")
    _box(ax, 0.77, 0.48, 0.19, 0.085, "Agent ID & Kill-Switch", "HMAC Agent Attribution\nHITL Gate + /admin/kill-switch", "#2E1065", "#A78BFA")
    _box(ax, 0.33, 0.37, 0.29, 0.085, "LLM Backend (mock | ollama | gemini)", "4GB VRAM qwen3.5:9b (num_gpu=25) or Cloud API", "#1E293B", "#94A3B8")
    _box(ax, 0.66, 0.37, 0.30, 0.085, "AIGC Provenance & Disclosure", "Manifest Banner + Signed Latent Envelope\nEU Art.50 · CA SB942 · KR · CN GB45438", "#064E3B", "#34D399")

    _arrow(ax, 0.625, 0.688, 0.425, 0.578, "#818CF8")
    _arrow(ax, 0.272, 0.415, 0.318, 0.515, "#F59E0B")
    _arrow(ax, 0.532, 0.522, 0.538, 0.522, "#A78BFA")
    _arrow(ax, 0.752, 0.522, 0.758, 0.522, "#A78BFA")
    _arrow(ax, 0.632, 0.412, 0.648, 0.412, "#34D399")

    # Zone 4: Forensics, Automated Auditor Evidence & Optional Cloud Hooks
    _zone(ax, 0.02, 0.04, 0.96, 0.27, "ZONE 4 — Tamper-Evident Forensics, Automated Auditor Dossier & Optional Cloud Hooks", "#22C55E")
    _box(ax, 0.04, 0.07, 0.28, 0.16, "Merkle + SHA-256 Flight Recorder", "Policy-Versioned Hash Chain\nO(log N) Merkle Inclusion Proofs\nOCSF v1.1 SIEM JSONL Export", "#052E16", "#22C55E")
    _box(ax, 0.36, 0.07, 0.32, 0.16, "Automated Auditor Dossier (lnl-audit)", "NIST OSCAL v1.1.2 JSON · Traceability CSV\nSystem Card · FRIA/DPIA · EU Annex IV\nWeighted 0–100 Readiness Index", "#052E16", "#22C55E")
    _box(ax, 0.72, 0.07, 0.24, 0.16, "Optional GCP Compliance Suite", "GCP_ENABLED=false Default (.env Only)\nCloud KMS DEK Wrap · Cloud DLP\nCloud Logging & WORM Retention", "#172554", "#60A5FA")

    _arrow(ax, 0.37, 0.358, 0.20, 0.242, "#22C55E")
    _arrow(ax, 0.332, 0.15, 0.348, 0.15, "#22C55E")
    _arrow(ax, 0.84, 0.358, 0.84, 0.242, "#60A5FA")

    plt.tight_layout()
    fig.savefig(target, dpi=300, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    print(f"Saved 300-DPI architecture diagram -> {target}")
    return target


if __name__ == "__main__":
    generate_diagram()
