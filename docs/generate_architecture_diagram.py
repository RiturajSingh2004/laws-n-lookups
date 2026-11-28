"""
Laws N' Lookups — Programmatic 300-DPI System Architecture Diagram Generator

Renders `system_architecture_diagram.png` at 300 DPI in the exact Warm Obsidian
(`#0C0C0B`), Matte Stone (`#141412`), Hairline Border (`#2A2724`), and Burnt
Terracotta (`#E06C43`) editorial palette of the Laws N' Lookups web interface.
"""

from __future__ import annotations

import os
import sys

import matplotlib.patches as mpatches
import matplotlib.pyplot as plt

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config

BG_CANVAS = "#0C0C0B"
BG_ZONE = "#121110"
BG_CARD = "#181715"
BG_ACCENT_TINT = "#211612"
BORDER_SUBTLE = "#262421"
BORDER_STRONG = "#35322D"
INK_PRIMARY = "#F3F1ED"
INK_BODY = "#A39E98"
INK_MUTED = "#736E68"
ACCENT = "#E06C43"
SAGE = "#5DA87E"
OCHRE = "#D4974B"


def _box(
    ax: plt.Axes,
    x: float,
    y: float,
    w: float,
    h: float,
    title: str,
    subtitle: str,
    face: str = BG_CARD,
    edge: str = BORDER_STRONG,
    title_color: str = INK_PRIMARY,
    sub_color: str = INK_BODY,
) -> None:
    rect = mpatches.FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.011,rounding_size=0.014",
        facecolor=face,
        edgecolor=edge,
        linewidth=1.35,
    )
    ax.add_patch(rect)
    ax.text(
        x + w / 2,
        y + h * 0.65,
        title,
        ha="center",
        va="center",
        fontsize=9.1,
        fontweight="bold",
        color=title_color,
    )
    ax.text(
        x + w / 2,
        y + h * 0.27,
        subtitle,
        ha="center",
        va="center",
        fontsize=7.4,
        color=sub_color,
        linespacing=1.35,
    )


def _zone(ax: plt.Axes, x: float, y: float, w: float, h: float, eyebrow: str, label: str, edge: str = BORDER_SUBTLE) -> None:
    rect = mpatches.FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.01,rounding_size=0.016",
        facecolor=BG_ZONE,
        edgecolor=edge,
        linewidth=1.2,
        linestyle="-",
    )
    ax.add_patch(rect)
    ax.text(
        x + 0.016,
        y + h - 0.022,
        f"{eyebrow}  ·  {label}",
        ha="left",
        va="top",
        fontsize=8.7,
        fontweight="bold",
        color=ACCENT,
    )


def _arrow(ax: plt.Axes, x1: float, y1: float, x2: float, y2: float, color: str = INK_MUTED) -> None:
    ax.annotate(
        "",
        xy=(x2, y2),
        xytext=(x1, y1),
        arrowprops={"arrowstyle": "-|>,head_width=0.32,head_length=0.5", "color": color, "lw": 1.4},
    )


def generate_diagram(out_path: str | None = None) -> str:
    target = out_path or os.path.join(config.ROOT_DIR, "system_architecture_diagram.png")
    fig, ax = plt.subplots(figsize=(15, 9), dpi=300)
    fig.patch.set_facecolor(BG_CANVAS)
    ax.set_facecolor(BG_CANVAS)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # Editorial Header
    ax.text(
        0.5,
        0.968,
        "Laws N' Lookups — Global AI Policy Reference & Compliance-by-Design Architecture",
        ha="center",
        va="center",
        fontsize=13.8,
        fontweight="bold",
        color=INK_PRIMARY,
    )
    ax.text(
        0.5,
        0.935,
        "US · EU · South Korea · China · India · Singapore   |   AES-256-GCM Crypto-Shredding   |   Merkle Flight Recorder   |   OSCAL · SARIF · OCSF · OPA Rego",
        ha="center",
        va="center",
        fontsize=8.6,
        color=INK_MUTED,
    )

    # Zone 1: Weekly Regulatory Tracker & Free Comparator
    _zone(ax, 0.02, 0.68, 0.96, 0.22, "ZONE 01", "Free Weekly Regulatory Feed Sync & Static Lookup Web App ($0/mo)")
    _box(ax, 0.04, 0.70, 0.20, 0.13, "6 Official Gov Feeds", "US FedReg · EU AI Office · IN PIB\nSG IMDA · KR MSIT · CN CAC/OECD")
    _box(ax, 0.28, 0.70, 0.20, 0.13, "Weekly GitHub Cron", "SHA-256 Diff & Deduplication\nuv run lnl-sync --live")
    _box(ax, 0.52, 0.70, 0.21, 0.13, "Canonical Knowledge Graph", "6 JSON Schemas + 16 Controls\nHigh-Water-Mark Union")
    _box(
        ax,
        0.77,
        0.70,
        0.19,
        0.13,
        "Laws N' Lookups Web UI",
        "12-Dim Comparator · Crosswalk\nReadiness Scope & Weekly Radar",
        face=BG_ACCENT_TINT,
        edge=ACCENT,
        title_color=INK_PRIMARY,
        sub_color="#D6CFC8",
    )
    _arrow(ax, 0.252, 0.765, 0.268, 0.765, ACCENT)
    _arrow(ax, 0.492, 0.765, 0.508, 0.765, ACCENT)
    _arrow(ax, 0.742, 0.765, 0.758, 0.765, ACCENT)

    # Zone 2: Shift-Left Pre-Deploy Gate
    _zone(ax, 0.02, 0.35, 0.26, 0.29, "ZONE 02", "Shift-Left CI Gate")
    _box(ax, 0.04, 0.48, 0.22, 0.085, "Manifest & Waiver Scanner", "lnl-scan -> SARIF 2.1.0", edge=OCHRE)
    _box(ax, 0.04, 0.37, 0.22, 0.085, "Portable OPA Rego Bundle", "ai_compliance.rego + YAML", edge=OCHRE)

    # Zone 3: Runtime Compliance-by-Design Control Plane
    _zone(ax, 0.31, 0.35, 0.67, 0.29, "ZONE 03", "Runtime Compliance-by-Design Gateway (FastAPI + Multi-Provider LLM)")
    _box(ax, 0.33, 0.48, 0.19, 0.085, "Policy Decision Point", "Enforce/Audit · Validate/Mutate\nPII Redactor + Art. 5 Block", face=BG_ACCENT_TINT, edge=ACCENT)
    _box(ax, 0.55, 0.48, 0.19, 0.085, "Consent & Crypto-Shredder", "Purpose Ledger + DSAR Export\nPer-Subject AES-256-GCM DEK")
    _box(ax, 0.77, 0.48, 0.19, 0.085, "Agent ID & Kill-Switch", "HMAC Agent Attribution\nHITL Gate + /admin/kill-switch")
    _box(ax, 0.33, 0.37, 0.29, 0.085, "LLM Backend (mock | ollama | gemini)", "4GB VRAM qwen3.5:9b (num_gpu=25) or Cloud API")
    _box(ax, 0.66, 0.37, 0.30, 0.085, "AIGC Provenance & Disclosure", "Manifest Banner + Signed Latent Envelope\nEU Art.50 · CA SB942 · KR · CN GB45438", edge=SAGE)

    _arrow(ax, 0.625, 0.688, 0.425, 0.578, ACCENT)
    _arrow(ax, 0.272, 0.415, 0.318, 0.515, OCHRE)
    _arrow(ax, 0.532, 0.522, 0.538, 0.522, INK_MUTED)
    _arrow(ax, 0.752, 0.522, 0.758, 0.522, INK_MUTED)
    _arrow(ax, 0.632, 0.412, 0.648, 0.412, SAGE)

    # Zone 4: Forensics, Automated Auditor Evidence & Optional Cloud Hooks
    _zone(ax, 0.02, 0.04, 0.96, 0.27, "ZONE 04", "Tamper-Evident Forensics, Automated Auditor Dossier & Optional Cloud Hooks")
    _box(ax, 0.04, 0.07, 0.28, 0.16, "Merkle + SHA-256 Flight Recorder", "Policy-Versioned Hash Chain\nO(log N) Merkle Inclusion Proofs\nOCSF v1.1 SIEM JSONL Export", edge=SAGE)
    _box(ax, 0.36, 0.07, 0.32, 0.16, "Automated Auditor Dossier (lnl-audit)", "NIST OSCAL v1.1.2 JSON · Traceability CSV\nSystem Card · FRIA/DPIA · EU Annex IV\nWeighted 0–100 Readiness Index", face=BG_ACCENT_TINT, edge=ACCENT)
    _box(ax, 0.72, 0.07, 0.24, 0.16, "Optional GCP Compliance Suite", "GCP_ENABLED=false Default (.env Only)\nCloud KMS DEK Wrap · Cloud DLP\nCloud Logging & WORM Retention")

    _arrow(ax, 0.37, 0.358, 0.20, 0.242, SAGE)
    _arrow(ax, 0.332, 0.15, 0.348, 0.15, ACCENT)
    _arrow(ax, 0.84, 0.358, 0.84, 0.242, INK_MUTED)

    plt.tight_layout()
    fig.savefig(target, dpi=300, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    print(f"Saved editorial 300-DPI architecture diagram -> {target}")
    return target


if __name__ == "__main__":
    generate_diagram()
