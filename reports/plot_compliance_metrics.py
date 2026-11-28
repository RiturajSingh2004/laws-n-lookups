"""
Laws N' Lookups — Programmatic 300-DPI Compliance Readiness & Statutory Bounds Plotter

Generates `reports/compliance_readiness_charts.png` from live `readiness_summary.json`
and the 6-jurisdiction knowledge graph.
"""

from __future__ import annotations

import json
import os
import sys

import matplotlib.pyplot as plt
import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config
from compliance.knowledge_graph import RegulatoryKnowledgeGraph
from evidence.report_builder import generate_all_reports


def plot_metrics(out_path: str | None = None) -> str:
    summary_path = os.path.join(config.REPORTS_DIR, "readiness_summary.json")
    if os.path.isfile(summary_path):
        with open(summary_path, encoding="utf-8") as f:
            ev = json.load(f)
    else:
        ev = generate_all_reports()

    kg = RegulatoryKnowledgeGraph()
    target = out_path or os.path.join(config.REPORTS_DIR, "compliance_readiness_charts.png")

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15, 6.2), dpi=300)
    fig.patch.set_facecolor("#0B1020")
    for ax in (ax1, ax2):
        ax.set_facecolor("#131B31")
        for spine in ax.spines.values():
            spine.set_color("#28365C")
        ax.tick_params(colors="#CBD5E1", labelsize=8.5)

    # Panel A: Readiness Scores across 9 Frameworks
    fws = list(ev["readiness_by_framework"].keys())
    tech_scores = [ev["readiness_by_framework"][k]["automated_technical_score"] for k in fws]
    overall_scores = [ev["readiness_by_framework"][k]["overall_readiness_index"] for k in fws]

    y = np.arange(len(fws))
    h = 0.36
    ax1.barh(y + h / 2, tech_scores, height=h, color="#22C55E", label="Automated Technical Controls (%)")
    ax1.barh(
        y - h / 2,
        overall_scores,
        height=h,
        color="#38BDF8",
        label="Overall Readiness Index (0–100, Human Rep Tracked)",
    )
    ax1.set_yticks(y)
    ax1.set_yticklabels(fws, fontweight="bold")
    ax1.set_xlim(0, 116)
    ax1.set_xlabel("Compliance Score", color="#E2E8F0", fontsize=9.5)
    ax1.set_title(
        "A. Automated Technical Pass Rate vs. Overall Readiness Index",
        color="#F8FAFC",
        fontsize=10.5,
        fontweight="bold",
        pad=12,
    )
    for idx, (tv, ov) in enumerate(zip(tech_scores, overall_scores, strict=False)):
        ax1.text(tv + 1.2, idx + h / 2, f"{tv:.0f}%", va="center", fontsize=7.5, color="#86EFAC")
        ax1.text(ov + 1.2, idx - h / 2, f"{ov:.1f}", va="center", fontsize=7.5, color="#7DD3FC")
    ax1.legend(
        loc="upper center",
        bbox_to_anchor=(0.5, -0.14),
        ncol=1,
        facecolor="#0B1020",
        edgecolor="#28365C",
        labelcolor="#E2E8F0",
        fontsize=7.8,
    )

    # Panel B: Statutory Retention & Incident SLA Comparison + Union
    codes = ["US", "EU", "SG", "KR", "IN", "CN"]
    pii_caps = [kg.jurisdictions[c]["runtime_defaults"]["pii_retention_max_days"] for c in codes]
    audit_floors = [kg.jurisdictions[c]["runtime_defaults"]["audit_retention_days"] for c in codes]
    sla_hours = [kg.jurisdictions[c]["runtime_defaults"]["incident_report_hours"] for c in codes]

    hwm = ev["high_water_mark"]
    labels = codes + ["UNION"]
    pii_caps.append(hwm["pii_retention_max_days"])
    audit_floors.append(hwm["audit_retention_days"])
    sla_hours.append(hwm["incident_report_hours"])

    x = np.arange(len(labels))
    w = 0.28
    ax2.bar(x - w, pii_caps, width=w * 0.9, color="#F59E0B", label="Max PII Retention Cap (Days)")
    ax2.bar(x, audit_floors, width=w * 0.9, color="#818CF8", label="Min Audit Log Floor (Days)")
    ax2.bar(x + w, sla_hours, width=w * 0.9, color="#F43F5E", label="Breach Notification SLA (Hours)")

    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, fontweight="bold")
    ax2.set_ylabel("Days / Hours", color="#E2E8F0", fontsize=9.5)
    ax2.set_title(
        "B. Regional Statutory Bounds & High-Water-Mark Union",
        color="#F8FAFC",
        fontsize=10.5,
        fontweight="bold",
        pad=12,
    )
    for i, (p, a, s) in enumerate(zip(pii_caps, audit_floors, sla_hours, strict=False)):
        ax2.text(i - w, p + 7, f"{p}d", ha="center", fontsize=6.8, color="#FCD34D")
        ax2.text(i, a + 7, f"{a}d", ha="center", fontsize=6.8, color="#C7D2FE")
        ax2.text(i + w, s + 7, f"{s}h", ha="center", fontsize=6.8, color="#FDA4AF")
    ax2.set_ylim(0, 425)
    ax2.legend(loc="upper left", facecolor="#0B1020", edgecolor="#28365C", labelcolor="#E2E8F0", fontsize=7.8)

    plt.tight_layout()
    fig.savefig(target, dpi=300, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    print(f"Saved 300-DPI compliance metrics chart -> {target}")
    return target


if __name__ == "__main__":
    plot_metrics()
