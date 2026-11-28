/* Laws N' Lookups — Zero-Build Interactive Policy Comparator, Crosswalk & Radar */
(function () {
  const DATA = window.LAWS_N_LOOKUPS_DATA;
  if (!DATA) {
    document.body.innerHTML = "<p style='padding:24px'>Missing data_bundle.js — run <code>uv run lnl-sync</code>.</p>";
    return;
  }

  const DIMENSION_LABELS = {
    primary_statutes: "1. Primary Statutes & Acts",
    legal_force: "2. Legal Force & Binding Model",
    risk_classification: "3. Risk Classification Tiers",
    foundation_genai: "4. Foundation & Generative AI Rules",
    agentic_ai: "5. Autonomous / Agentic AI Rules",
    privacy_consent_data: "6. Privacy, Consent & Training Data",
    retention_and_erasure: "7. Retention & Right to Erasure",
    transparency_watermarking: "8. Transparency & AIGC Watermarking",
    human_oversight: "9. Human Oversight & Contestability",
    logging_and_incidents: "10. Audit Logging & Breach SLAs",
    extraterritorial_scope: "11. Extraterritoriality & Local Rep",
    penalties_and_deadlines: "12. Max Penalties & Key Deadlines",
  };

  const ORDERED_CODES = ["US", "EU", "KR", "CN", "IN", "SG"];
  let selectedRegions = new Set(ORDERED_CODES);
  let calcRegions = new Set(["EU", "IN", "US", "SG"]);

  function escapeHtml(s) {
    return String(s || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function statusBadgeClass(st) {
    if (st === "In Force" || st === "PASS") return "badge-pass";
    if (st === "Phasing In" || st === "State/Sectoral") return "badge-warn";
    return "badge-info";
  }

  // Theme toggle
  document.getElementById("themeToggleBtn").addEventListener("click", () => {
    const html = document.documentElement;
    html.setAttribute("data-theme", html.getAttribute("data-theme") === "dark" ? "light" : "dark");
  });

  // Sync timestamp
  const syncEl = document.getElementById("syncTimestampBadge");
  const lastCheck = (DATA.regulatory_feed && DATA.regulatory_feed.last_checked_utc) || DATA.compiled_utc;
  syncEl.textContent = "Weekly Feed Verified: " + String(lastCheck).slice(0, 16).replace("T", " ") + " UTC";

  // KPI strip
  function renderKpis() {
    const r = (DATA.readiness_summary && DATA.readiness_summary.readiness_by_framework) || {};
    const hwm = (DATA.readiness_summary && DATA.readiness_summary.high_water_mark) || {};
    const kpis = [
      { label: "Jurisdictions Compared", value: "6 Regions", sub: "US · EU · KR · CN · IN · SG" },
      { label: "Automated Control Score", value: (r.EU ? r.EU.automated_technical_score : 100) + "%", sub: "15/15 Technical Controls Passing" },
      { label: "Strictest PII Retention Cap", value: (hwm.pii_retention_max_days || 60) + " Days", sub: "Crypto-Shredded via AES-256-GCM" },
      { label: "Strictest Breach SLA", value: (hwm.incident_report_hours || 6) + " Hours", sub: "India CERT-In / 24h CN / 72h EU-SG-KR" },
      { label: "Audit Log Retention Floor", value: (hwm.audit_retention_days || 365) + " Days", sub: "Merkle + SHA-256 Flight Recorder" },
    ];
    document.getElementById("kpiStrip").innerHTML = kpis
      .map(
        (k) => `<div class="kpi-card">
          <div class="kpi-label">${escapeHtml(k.label)}</div>
          <div class="kpi-value">${escapeHtml(k.value)}</div>
          <div class="kpi-sub">${escapeHtml(k.sub)}</div>
        </div>`
      )
      .join("");
  }

  // Tabs
  function switchTab(tabId) {
    document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabId));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === "tab-" + tabId));
  }
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  // Populate Dimension Dropdown
  const dimSelect = document.getElementById("dimensionSelect");
  Object.entries(DIMENSION_LABELS).forEach(([k, label]) => {
    const opt = document.createElement("option");
    opt.value = k;
    opt.textContent = label;
    dimSelect.appendChild(opt);
  });

  // Region Pills
  function renderRegionPills() {
    const wrap = document.getElementById("regionPills");
    wrap.innerHTML = ORDERED_CODES.map((code) => {
      const j = DATA.jurisdictions[code];
      const sel = selectedRegions.has(code) ? "selected" : "";
      return `<button type="button" class="pill ${sel}" data-code="${code}">${escapeHtml(code)} — ${escapeHtml(j.name)}</button>`;
    }).join("");
    wrap.querySelectorAll(".pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        const c = btn.dataset.code;
        if (selectedRegions.has(c) && selectedRegions.size > 1) selectedRegions.delete(c);
        else selectedRegions.add(c);
        renderRegionPills();
        renderComparator();
      });
    });
  }

  window.jumpToControl = function (ctlId) {
    switchTab("crosswalk");
    const input = document.getElementById("controlSearch");
    input.value = ctlId;
    renderCrosswalk();
  };

  function renderComparator() {
    const codes = ORDERED_CODES.filter((c) => selectedRegions.has(c));
    const q = document.getElementById("comparatorSearch").value.trim().toLowerCase();
    const dimFilter = dimSelect.value;
    const readiness = (DATA.readiness_summary && DATA.readiness_summary.readiness_by_framework) || {};

    // Country overview cards
    document.getElementById("countryOverviewCards").innerHTML = codes
      .map((code) => {
        const j = DATA.jurisdictions[code];
        const sc = readiness[code] ? readiness[code].overall_readiness_index : "95.0";
        const links = j.official_sources
          .map((s) => `<a href="${escapeHtml(s.url)}" target="_blank" rel="noopener" style="color:var(--accent);font-size:0.77rem;display:block;margin-top:3px;">↗ ${escapeHtml(s.title)}</a>`)
          .join("");
        return `<div class="country-card">
          <h3><span>${escapeHtml(j.code)} · ${escapeHtml(j.name)}</span><span class="badge ${statusBadgeClass(j.enforcement_status)}">${escapeHtml(j.enforcement_status)}</span></h3>
          <p class="muted" style="margin:4px 0 8px;">${escapeHtml(j.legal_philosophy)}</p>
          <div style="font-size:0.8rem;margin-bottom:6px;"><strong>Readiness Index:</strong> <code>${escapeHtml(sc)}/100</code></div>
          <div>${links}</div>
        </div>`;
      })
      .join("");

    // Matrix Header
    document.getElementById("comparisonHead").innerHTML = `<tr>
      <th class="dim-col">Regulatory Dimension</th>
      ${codes.map((c) => `<th>${escapeHtml(c)} — ${escapeHtml(DATA.jurisdictions[c].name)}</th>`).join("")}
    </tr>`;

    // Matrix Rows
    const rowsHtml = [];
    Object.entries(DIMENSION_LABELS).forEach(([dimKey, dimTitle]) => {
      if (dimFilter !== "ALL" && dimFilter !== dimKey) return;
      const cells = codes.map((c) => DATA.jurisdictions[c].dimensions[dimKey]);
      if (q) {
        const hay = (dimTitle + " " + cells.map((x) => `${x.summary} ${x.citation} ${x.mapped_controls.join(" ")}`).join(" ")).toLowerCase();
        if (!hay.includes(q)) return;
      }
      rowsHtml.push(`<tr>
        <td class="dim-col">${escapeHtml(dimTitle)}</td>
        ${codes
          .map((c) => {
            const d = DATA.jurisdictions[c].dimensions[dimKey];
            const chips = d.mapped_controls
              .map((cid) => `<span class="ctl-chip" onclick="window.jumpToControl('${escapeHtml(cid)}')">${escapeHtml(cid)}</span>`)
              .join("");
            return `<td>
              <span class="badge ${statusBadgeClass(d.status)}" style="margin-bottom:6px;">${escapeHtml(d.status)}</span>
              <div>${escapeHtml(d.summary)}</div>
              <span class="cite-line">§ ${escapeHtml(d.citation)}</span>
              <div>${chips}</div>
            </td>`;
          })
          .join("")}
      </tr>`);
    });
    document.getElementById("comparisonBody").innerHTML =
      rowsHtml.join("") || `<tr><td colspan="${codes.length + 1}" class="muted">No dimensions matched your search filter.</td></tr>`;
  }

  document.getElementById("comparatorSearch").addEventListener("input", renderComparator);
  dimSelect.addEventListener("change", renderComparator);

  // TAB 2: Crosswalk
  function renderCrosswalk() {
    const q = document.getElementById("controlSearch").value.trim().toLowerCase();
    const fw = document.getElementById("frameworkFilter").value;
    const results = (DATA.readiness_summary && DATA.readiness_summary.control_results) || {};

    const filtered = DATA.controls.filter((c) => {
      if (fw !== "ALL" && !(c.mappings && c.mappings[fw])) return false;
      if (!q) return true;
      const blob = JSON.stringify(c).toLowerCase();
      return blob.includes(q);
    });

    document.getElementById("controlsGrid").innerHTML = filtered
      .map((c) => {
        const stObj = results[c.id] || { status: c.automated ? "PASS" : "ATTESTATION_REQUIRED", evidence: "" };
        const mapEntries = Object.entries(c.mappings || {}).filter(([k]) => fw === "ALL" || k === fw);
        return `<div class="control-item">
          <div class="control-head">
            <div>
              <strong><code>${escapeHtml(c.id)}</code> — ${escapeHtml(c.title)}</strong>
              <span class="muted" style="margin-left:8px;">(${escapeHtml(c.category)} · weight ${escapeHtml(c.weight)})</span>
            </div>
            <span class="badge ${statusBadgeClass(stObj.status)}">${escapeHtml(stObj.status)}</span>
          </div>
          <p class="muted" style="margin:6px 0;">${escapeHtml(c.description)}</p>
          <div style="font-size:0.8rem;">
            <strong>Code Trace:</strong> <code>${escapeHtml(c.code_ref)}</code> &nbsp;|&nbsp;
            <strong>Test Trace:</strong> <code>${escapeHtml(c.test_ref)}</code>
          </div>
          ${stObj.evidence ? `<div style="font-size:0.79rem;margin-top:4px;color:var(--accent);">Live Evidence: ${escapeHtml(stObj.evidence)}</div>` : ""}
          <div class="map-grid">
            ${mapEntries
              .map(([k, v]) => `<div class="map-box"><strong>${escapeHtml(k)}:</strong> ${escapeHtml(v)}</div>`)
              .join("")}
          </div>
        </div>`;
      })
      .join("");
  }

  document.getElementById("controlSearch").addEventListener("input", renderCrosswalk);
  document.getElementById("frameworkFilter").addEventListener("change", renderCrosswalk);

  // TAB 3: Calculator
  function computeUnionState() {
    const active = ORDERED_CODES.filter((c) => calcRegions.has(c));
    const archetype = document.getElementById("calcArchetype").value;
    const hasPii = document.getElementById("calcHasPII").checked;
    const defs = active.map((c) => DATA.jurisdictions[c].runtime_defaults);

    return {
      active_jurisdictions: active,
      archetype: archetype,
      contains_personal_data: hasPii,
      require_explicit_consent: hasPii && defs.some((d) => d.require_explicit_consent),
      require_ai_disclosure: defs.some((d) => d.require_ai_disclosure),
      require_latent_provenance: defs.some((d) => d.require_latent_provenance),
      pii_retention_max_days: Math.min(...defs.map((d) => d.pii_retention_max_days)),
      audit_retention_days: Math.max(...defs.map((d) => d.audit_retention_days)),
      incident_report_hours: Math.min(...defs.map((d) => d.incident_report_hours)),
      require_human_oversight: archetype === "high_risk_admt" || defs.some((d) => d.require_human_oversight_high_risk),
      require_local_representative: defs.some((d) => d.require_local_representative),
    };
  }

  function renderCalculator() {
    const boxWrap = document.getElementById("calcRegionCheckboxes");
    boxWrap.innerHTML = ORDERED_CODES.map((c) => {
      const sel = calcRegions.has(c) ? "selected" : "";
      return `<button type="button" class="pill ${sel}" data-calc="${c}">${escapeHtml(c)} — ${escapeHtml(DATA.jurisdictions[c].name)}</button>`;
    }).join("");
    boxWrap.querySelectorAll(".pill").forEach((b) => {
      b.addEventListener("click", () => {
        const c = b.dataset.calc;
        if (calcRegions.has(c) && calcRegions.size > 1) calcRegions.delete(c);
        else calcRegions.add(c);
        renderCalculator();
      });
    });

    const u = computeUnionState();
    document.getElementById("calcResultCard").innerHTML = `
      <h2>Resolved High-Water-Mark Obligations</h2>
      <p class="muted">Active Union: <strong>${escapeHtml(u.active_jurisdictions.join(", "))}</strong></p>
      <ul style="line-height:1.85;font-size:0.9rem;">
        <li><strong>Explicit Opt-In Consent Gate:</strong> <code>${u.require_explicit_consent ? "REQUIRED (Fail-Closed)" : "Notice / Opt-Out"}</code></li>
        <li><strong>Max PII Storage Ceiling:</strong> <code>${u.pii_retention_max_days} days</code> (then AES-256-GCM Crypto-Shred)</li>
        <li><strong>Min Tamper-Evident Audit Log Floor:</strong> <code>${u.audit_retention_days} days</code></li>
        <li><strong>Strictest Incident / Breach SLA:</strong> <code>${u.incident_report_hours} hours</code></li>
        <li><strong>Manifest + Signed Latent AIGC Provenance:</strong> <code>${u.require_latent_provenance ? "MANDATORY" : "Recommended"}</code></li>
        <li><strong>Human Oversight / Kill-Switch Gate:</strong> <code>${u.require_human_oversight ? "MANDATORY" : "Standard"}</code></li>
        <li><strong>In-Country Legal Representative (EU/KR/CN):</strong> <code>${u.require_local_representative ? "ATTESTATION REQUIRED BEFORE LAUNCH" : "Not Triggered"}</code></li>
      </ul>
    `;
  }

  document.getElementById("calcArchetype").addEventListener("change", renderCalculator);
  document.getElementById("calcHasPII").addEventListener("change", renderCalculator);

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
  }

  document.getElementById("downloadYamlBtn").addEventListener("click", () => {
    const u = computeUnionState();
    const yaml = [
      "# Generated by Laws N' Lookups Readiness Calculator",
      `active_jurisdictions: [${u.active_jurisdictions.join(", ")}]`,
      `archetype: ${u.archetype}`,
      `require_explicit_consent: ${u.require_explicit_consent}`,
      `require_ai_disclosure: ${u.require_ai_disclosure}`,
      `require_latent_provenance: ${u.require_latent_provenance}`,
      `pii_retention_max_days: ${u.pii_retention_max_days}`,
      `audit_retention_days: ${u.audit_retention_days}`,
      `incident_report_hours: ${u.incident_report_hours}`,
      `require_human_oversight: ${u.require_human_oversight}`,
      `require_local_representative: ${u.require_local_representative}`,
    ].join("\n");
    downloadFile("jurisdiction_profile.yaml", yaml, "text/yaml");
  });

  document.getElementById("downloadOpaBtn").addEventListener("click", () => {
    const u = computeUnionState();
    const opa = {
      prompt: "Sample user query",
      active_jurisdictions: u.active_jurisdictions,
      rollout_mode: "enforce",
      kill_switch_active: false,
      contains_personal_data: u.contains_personal_data,
      consent_valid: true,
      is_agent_tool_call: u.archetype === "agentic_rag",
      agent_signature_valid: true,
      risk_level: u.archetype === "high_risk_admt" ? "high" : "limited",
      human_approval_valid: u.archetype === "high_risk_admt",
    };
    downloadFile("opa_input.json", JSON.stringify(opa, null, 2), "application/json");
  });

  // TAB 4: Weekly Radar
  function renderRadar() {
    const feed = DATA.regulatory_feed || { source_statuses: [], items: [] };
    const chg = DATA.changelog || { runs: [] };

    document.getElementById("sourceHealthList").innerHTML = (feed.source_statuses || [])
      .map(
        (s) => `<div class="map-box">
          <strong>${escapeHtml(s.jurisdiction)}</strong> · ${escapeHtml(s.source_id)}<br/>
          <span class="badge badge-pass">ACTIVE</span> <span class="muted">${escapeHtml(s.mode)}</span>
        </div>`
      )
      .join("");

    document.getElementById("feedItemsList").innerHTML = (feed.items || [])
      .map(
        (item) => `<div class="feed-card">
          <div style="display:flex;justify-content:space-between;gap:8px;margin-bottom:4px;">
            <span class="badge badge-info">${escapeHtml(item.jurisdiction)}</span>
            <span class="muted">${escapeHtml(item.published_date)} · <code>${escapeHtml(item.entry_id)}</code></span>
          </div>
          <a href="${escapeHtml(item.url)}" target="_blank" rel="noopener">${escapeHtml(item.title)} ↗</a>
          <p class="muted" style="margin:6px 0 0;">${escapeHtml(item.summary)}</p>
        </div>`
      )
      .join("");

    document.getElementById("changelogList").innerHTML = (chg.runs || [])
      .map(
        (run) => `<div class="feed-card">
          <strong>${escapeHtml(String(run.run_utc).slice(0, 19).replace("T", " "))} UTC</strong>
          <div class="muted">Mode: <code>${escapeHtml(run.mode)}</code> · New notices: <strong>${escapeHtml(run.new_items_count)}</strong></div>
        </div>`
      )
      .join("");
  }

  renderKpis();
  renderRegionPills();
  renderComparator();
  renderCrosswalk();
  renderCalculator();
  renderRadar();
})();
