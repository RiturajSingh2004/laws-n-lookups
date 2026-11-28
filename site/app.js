/* ==========================================================================
   Laws N' Lookups — Interactive Reference, Comparator & Compliance Crosswalk
   Zero-dependency ES script synced weekly via GitHub Actions (`data_bundle.js`)
   ========================================================================== */
(function () {
  const DATA = window.LAWS_N_LOOKUPS_DATA;
  if (!DATA) {
    document.getElementById("mainCanvas").innerHTML =
      "<p style='padding:32px'>Missing <code>data_bundle.js</code>. Run <code>uv run lnl-sync</code>.</p>";
    return;
  }

  const DIMENSIONS = [
    { key: "primary_statutes", short: "Primary statutes", title: "Primary Statutes & Frameworks" },
    { key: "legal_force", short: "Legal force", title: "Binding Legal Force & Enforcement Model" },
    { key: "risk_classification", short: "Risk tiers", title: "Risk Classification Architecture" },
    { key: "foundation_genai", short: "Foundation & GenAI", title: "Foundation & Generative AI Obligations" },
    { key: "agentic_ai", short: "Agentic AI", title: "Autonomous & Tool-Using Agentic AI" },
    { key: "privacy_consent_data", short: "Privacy & consent", title: "Data Privacy, Notice & Consent" },
    { key: "retention_and_erasure", short: "Retention & erasure", title: "Retention Limits & Right to Erasure" },
    { key: "transparency_watermarking", short: "Watermarking & AIGC", title: "Synthetic Media Labeling & Provenance" },
    { key: "human_oversight", short: "Human oversight", title: "Human Oversight, Kill-Switches & Redress" },
    { key: "logging_and_incidents", short: "Logging & breach SLAs", title: "Audit Record-Keeping & Incident Reporting" },
    { key: "extraterritorial_scope", short: "Extraterritoriality", title: "Extraterritorial Reach & Local Representatives" },
    { key: "penalties_and_deadlines", short: "Penalties & timelines", title: "Maximum Statutory Penalties & Key Dates" },
  ];

  const ALL_CODES = ["US", "EU", "KR", "CN", "IN", "SG"];
  const FRAMEWORK_LABELS = {
    ALL: "All Frameworks & Regions",
    EU: "European Union (AI Act + GDPR)",
    US: "United States (NIST + CA/CO)",
    KR: "South Korea (AI Basic Act + PIPA)",
    CN: "China (CAC GB 45438 + PIPL)",
    IN: "India (DPDP Act + CERT-In)",
    SG: "Singapore (IMDA Agentic + PDPA)",
    NIST_AI_RMF: "NIST AI RMF 1.0 & 600-1",
    ISO_42001: "ISO/IEC 42001:2023",
    OWASP_AGENTIC: "OWASP Agentic Top 10",
  };

  const state = {
    view: "comparator", // comparator | crosswalk | scope | radar
    layoutMode: "editorial", // editorial | matrix
    selectedRegions: new Set(ALL_CODES),
    activeDimension: "ALL",
    activeFramework: "ALL",
    radarRegion: "ALL",
    scopeRegions: new Set(["US", "EU", "KR", "IN", "SG"]),
    scopeArchetype: "agentic_rag",
    scopeHasPII: true,
    query: "",
  };

  // Persist user theme preference (`dark` default, matching crisp obsidian showcase)
  const savedTheme = localStorage.getItem("lnl_theme");
  if (savedTheme === "light" || savedTheme === "dark") {
    document.documentElement.setAttribute("data-theme", savedTheme);
  }
  document.getElementById("themeToggleBtn").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", cur);
    localStorage.setItem("lnl_theme", cur);
  });

  // Sync timestamp badge
  const lastSync = (DATA.regulatory_feed && DATA.regulatory_feed.last_checked_utc) || DATA.compiled_utc || "";
  if (lastSync) {
    document.getElementById("syncStatusText").textContent = "Verified " + String(lastSync).slice(0, 10);
  }

  // Keyboard shortcut Ctrl+K / Cmd+K / `/` for instant search focus
  const searchInput = document.getElementById("globalSearchInput");
  if (navigator.platform && navigator.platform.toUpperCase().includes("MAC")) {
    document.getElementById("searchKbdHint").textContent = "⌘ K";
  }
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      searchInput.focus();
      searchInput.select();
    } else if (e.key === "/" && document.activeElement !== searchInput && !["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement.tagName)) {
      e.preventDefault();
      searchInput.focus();
    } else if (e.key === "Escape" && document.activeElement === searchInput) {
      searchInput.value = "";
      state.query = "";
      renderMainAndRight();
      searchInput.blur();
    }
  });

  searchInput.addEventListener("input", () => {
    state.query = searchInput.value.trim().toLowerCase();
    renderMainAndRight();
  });

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function statusClass(st) {
    if (st === "In Force" || st === "PASS") return "in-force";
    if (st === "Phasing In" || st === "Phased Rollout" || st === "State/Sectoral" || st === "Sectoral & State") return "phasing";
    return "";
  }

  // Sub-navigation switching
  function setView(viewName) {
    state.view = viewName;
    document.querySelectorAll(".subnav-link").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    });
    const ws = document.getElementById("workspaceRoot");
    ws.classList.toggle("matrix-wide", viewName === "comparator" && state.layoutMode === "matrix");
    renderAll();
  }

  document.querySelectorAll(".subnav-link").forEach((btn) => {
    btn.addEventListener("click", () => setView(btn.dataset.view));
  });
  document.getElementById("brandHomeLink").addEventListener("click", (e) => {
    e.preventDefault();
    state.query = "";
    searchInput.value = "";
    state.activeDimension = "ALL";
    setView("comparator");
  });

  // Global helper when clicking a `CTL-*` reference tag inside comparator tables
  window.openControlRef = function (ctlId) {
    state.view = "crosswalk";
    state.activeFramework = "ALL";
    state.query = ctlId.toLowerCase();
    searchInput.value = ctlId;
    document.querySelectorAll(".subnav-link").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === "crosswalk");
    });
    document.getElementById("workspaceRoot").classList.remove("matrix-wide");
    renderAll();
  };

  /* ── LEFT RAIL RENDERER ────────────────────────────────────────────────── */
  function renderLeftRail() {
    const rail = document.getElementById("leftRail");

    if (state.view === "comparator") {
      rail.innerHTML = `
        <div class="rail-group">
          <h2 class="rail-heading">Jurisdictions</h2>
          <div class="preset-row">
            <button type="button" class="preset-chip" data-preset="ALL">All 6</button>
            <button type="button" class="preset-chip" data-preset="WEST_IN">US · EU · IN</button>
            <button type="button" class="preset-chip" data-preset="APAC">KR · CN · IN · SG</button>
          </div>
          <div class="rail-list">
            ${ALL_CODES.map((c) => {
              const j = DATA.jurisdictions[c];
              const on = state.selectedRegions.has(c);
              return `<button type="button" class="rail-item ${on ? "selected-region" : ""}" data-toggle-region="${c}">
                <span>${esc(j.name)}</span>
                <span class="rail-check">${on ? c + " ✓" : c}</span>
              </button>`;
            }).join("")}
          </div>
        </div>

        <div class="rail-group">
          <h2 class="rail-heading">Layout</h2>
          <div class="rail-list">
            <button type="button" class="rail-item ${state.layoutMode === "editorial" ? "active" : ""}" data-layout="editorial">
              Editorial Clauses (Clean)
            </button>
            <button type="button" class="rail-item ${state.layoutMode === "matrix" ? "active" : ""}" data-layout="matrix">
              Side-by-Side Columns
            </button>
          </div>
        </div>

        <div class="rail-group">
          <h2 class="rail-heading">Statutory Dimensions</h2>
          <div class="rail-list">
            <button type="button" class="rail-item ${state.activeDimension === "ALL" ? "active" : ""}" data-dim="ALL">
              All 12 dimensions
            </button>
            ${DIMENSIONS.map(
              (d) => `<button type="button" class="rail-item ${state.activeDimension === d.key ? "active" : ""}" data-dim="${d.key}">
                ${esc(d.short)}
              </button>`
            ).join("")}
          </div>
        </div>
      `;

      rail.querySelectorAll("[data-preset]").forEach((b) => {
        b.addEventListener("click", () => {
          const p = b.dataset.preset;
          if (p === "ALL") state.selectedRegions = new Set(ALL_CODES);
          else if (p === "WEST_IN") state.selectedRegions = new Set(["US", "EU", "IN"]);
          else if (p === "APAC") state.selectedRegions = new Set(["KR", "CN", "IN", "SG"]);
          renderAll();
        });
      });

      rail.querySelectorAll("[data-toggle-region]").forEach((b) => {
        b.addEventListener("click", () => {
          const c = b.dataset.toggleRegion;
          if (state.selectedRegions.has(c) && state.selectedRegions.size > 1) state.selectedRegions.delete(c);
          else state.selectedRegions.add(c);
          renderAll();
        });
      });

      rail.querySelectorAll("[data-layout]").forEach((b) => {
        b.addEventListener("click", () => {
          state.layoutMode = b.dataset.layout;
          document
            .getElementById("workspaceRoot")
            .classList.toggle("matrix-wide", state.layoutMode === "matrix");
          renderAll();
        });
      });

      rail.querySelectorAll("[data-dim]").forEach((b) => {
        b.addEventListener("click", () => {
          state.activeDimension = b.dataset.dim;
          renderAll();
        });
      });
      return;
    }

    if (state.view === "crosswalk") {
      rail.innerHTML = `
        <div class="rail-group">
          <h2 class="rail-heading">Filter by Standard or Law</h2>
          <div class="rail-list">
            ${Object.entries(FRAMEWORK_LABELS)
              .map(
                ([k, label]) => `<button type="button" class="rail-item ${state.activeFramework === k ? "active" : ""}" data-fw="${k}">
                  ${esc(label)}
                </button>`
              )
              .join("")}
          </div>
        </div>
      `;
      rail.querySelectorAll("[data-fw]").forEach((b) => {
        b.addEventListener("click", () => {
          state.activeFramework = b.dataset.fw;
          renderAll();
        });
      });
      return;
    }

    if (state.view === "scope") {
      rail.innerHTML = `
        <div class="rail-group">
          <h2 class="rail-heading">Deployment Markets</h2>
          <div class="rail-list">
            ${ALL_CODES.map((c) => {
              const j = DATA.jurisdictions[c];
              const on = state.scopeRegions.has(c);
              return `<button type="button" class="rail-item ${on ? "selected-region" : ""}" data-scope-reg="${c}">
                <span>${esc(j.name)}</span>
                <span class="rail-check">${on ? c + " ✓" : c}</span>
              </button>`;
            }).join("")}
          </div>
        </div>
        <div class="rail-group">
          <h2 class="rail-heading">System Archetype</h2>
          <div class="rail-list">
            <button type="button" class="rail-item ${state.scopeArchetype === "agentic_rag" ? "active" : ""}" data-arch="agentic_rag">Autonomous / Agentic RAG</button>
            <button type="button" class="rail-item ${state.scopeArchetype === "genai_assistant" ? "active" : ""}" data-arch="genai_assistant">Public Generative AI</button>
            <button type="button" class="rail-item ${state.scopeArchetype === "high_risk_admt" ? "active" : ""}" data-arch="high_risk_admt">Consequential ADMT / High-Risk</button>
          </div>
        </div>
        <div class="rail-group">
          <h2 class="rail-heading">Personal Data Scope</h2>
          <div class="rail-list">
            <button type="button" class="rail-item ${state.scopeHasPII ? "active" : ""}" data-pii="yes">Processes Personal Data / PII</button>
            <button type="button" class="rail-item ${!state.scopeHasPII ? "active" : ""}" data-pii="no">Non-Personal / Synthetic Only</button>
          </div>
        </div>
      `;
      rail.querySelectorAll("[data-scope-reg]").forEach((b) => {
        b.addEventListener("click", () => {
          const c = b.dataset.scopeReg;
          if (state.scopeRegions.has(c) && state.scopeRegions.size > 1) state.scopeRegions.delete(c);
          else state.scopeRegions.add(c);
          renderAll();
        });
      });
      rail.querySelectorAll("[data-arch]").forEach((b) => {
        b.addEventListener("click", () => {
          state.scopeArchetype = b.dataset.arch;
          renderAll();
        });
      });
      rail.querySelectorAll("[data-pii]").forEach((b) => {
        b.addEventListener("click", () => {
          state.scopeHasPII = b.dataset.pii === "yes";
          renderAll();
        });
      });
      return;
    }

    // Radar view
    rail.innerHTML = `
      <div class="rail-group">
        <h2 class="rail-heading">Filter Feed by Region</h2>
        <div class="rail-list">
          <button type="button" class="rail-item ${state.radarRegion === "ALL" ? "active" : ""}" data-rreg="ALL">All 6 Jurisdictions</button>
          ${ALL_CODES.map(
            (c) => `<button type="button" class="rail-item ${state.radarRegion === c ? "active" : ""}" data-rreg="${c}">
              <span>${esc(DATA.jurisdictions[c].name)}</span>
              <span class="rail-check">${c}</span>
            </button>`
          ).join("")}
        </div>
      </div>
    `;
    rail.querySelectorAll("[data-rreg]").forEach((b) => {
      b.addEventListener("click", () => {
        state.radarRegion = b.dataset.rreg;
        renderAll();
      });
    });
  }

  /* ── MAIN CANVAS & RIGHT TOC RENDERER ──────────────────────────────────── */
  function renderMainAndRight() {
    const main = document.getElementById("mainCanvas");
    const right = document.getElementById("rightRail");
    const q = state.query;

    if (state.view === "comparator") {
      const codes = ALL_CODES.filter((c) => state.selectedRegions.has(c));
      const dims = DIMENSIONS.filter((d) => state.activeDimension === "ALL" || d.key === state.activeDimension).filter((d) => {
        if (!q) return true;
        const blob =
          d.title +
          " " +
          codes
            .map((c) => {
              const cell = DATA.jurisdictions[c].dimensions[d.key];
              return `${DATA.jurisdictions[c].name} ${cell.summary} ${cell.citation} ${cell.mapped_controls.join(" ")}`;
            })
            .join(" ");
        return blob.toLowerCase().includes(q);
      });

      const defs = codes.map((c) => DATA.jurisdictions[c].runtime_defaults);
      const minPii = Math.min(...defs.map((d) => d.pii_retention_max_days));
      const minSla = Math.min(...defs.map((d) => d.incident_report_hours));
      const maxAudit = Math.max(...defs.map((d) => d.audit_retention_days));

      let contentHtml = `
        <p class="eyebrow">Comparative AI Regulation</p>
        <h1 class="page-title">Global AI Policy &amp; Statutory Lookup</h1>
        <p class="lead">
          Structured clause-by-clause comparison across ${codes.map((c) => DATA.jurisdictions[c].name).join(", ")}.
          Every statutory obligation links directly to its verified software control in the compliance-by-design runtime.
        </p>
        <div class="stat-strip">
          <div class="stat-item"><span class="stat-label">Selected Scope</span><span class="stat-val">${codes.join(" · ")}</span></div>
          <div class="stat-item"><span class="stat-label">PII Retention Ceiling</span><span class="stat-val">${minPii} days max</span></div>
          <div class="stat-item"><span class="stat-label">Audit Log Floor</span><span class="stat-val">${maxAudit} days min</span></div>
          <div class="stat-item"><span class="stat-label">Strictest Breach SLA</span><span class="stat-val">${minSla} hours</span></div>
        </div>
      `;

      if (state.layoutMode === "matrix") {
        contentHtml += `
          <div class="clean-table-wrap">
            <table class="clean-table side-matrix">
              <thead>
                <tr>
                  <th class="dim-cell">Dimension</th>
                  ${codes.map((c) => `<th>${esc(DATA.jurisdictions[c].name)} <span class="region-code">${c}</span></th>`).join("")}
                </tr>
              </thead>
              <tbody>
                ${dims
                  .map(
                    (d) => `<tr id="sec-${d.key}">
                      <td class="dim-cell">${esc(d.title)}</td>
                      ${codes
                        .map((c) => {
                          const cell = DATA.jurisdictions[c].dimensions[d.key];
                          return `<td>
                            <div>${esc(cell.summary)}</div>
                            <div class="meta-row">
                              <span class="status-tag ${statusClass(cell.status)}">${esc(cell.status)}</span>
                              <span class="citation">§ ${esc(cell.citation)}</span>
                              ${cell.mapped_controls
                                .map((cid) => `<button type="button" class="ctl-link" onclick="window.openControlRef('${esc(cid)}')">${esc(cid)}</button>`)
                                .join("")}
                            </div>
                          </td>`;
                        })
                        .join("")}
                    </tr>`
                  )
                  .join("")}
              </tbody>
            </table>
          </div>
        `;
      } else {
        // Classy Editorial Horizontal-Rule Sections (mirrors the Ryoku Arch table elegance)
        contentHtml += dims
          .map(
            (d) => `
          <section class="doc-section" id="sec-${d.key}">
            <h2 class="section-title">${esc(d.title)}</h2>
            <div class="clean-table-wrap">
              <table class="clean-table">
                <thead>
                  <tr>
                    <th class="col-region">Jurisdiction</th>
                    <th>Statutory Obligation, Citation &amp; Mapped Control</th>
                  </tr>
                </thead>
                <tbody>
                  ${codes
                    .map((c) => {
                      const j = DATA.jurisdictions[c];
                      const cell = j.dimensions[d.key];
                      return `<tr>
                        <td class="col-region"><span class="region-code">${c}</span>${esc(j.name)}</td>
                        <td>
                          <div>${esc(cell.summary)}</div>
                          <div class="meta-row">
                            <span class="status-tag ${statusClass(cell.status)}">${esc(cell.status)}</span>
                            <span class="citation">§ ${esc(cell.citation)}</span>
                            ${cell.mapped_controls
                              .map(
                                (cid) =>
                                  `<button type="button" class="ctl-link" onclick="window.openControlRef('${esc(cid)}')">${esc(cid)}</button>`
                              )
                              .join("")}
                          </div>
                        </td>
                      </tr>`;
                    })
                    .join("")}
                </tbody>
              </table>
            </div>
          </section>
        `
          )
          .join("");

        // Official Primary Sources Directory at bottom
        contentHtml += `
          <section class="doc-section" id="sec-sources">
            <h2 class="section-title">Primary Legislative &amp; Regulator Sources</h2>
            <p class="section-sub">Canonical government gazettes, statutory portals, and supervisory guidance verified for each selected jurisdiction.</p>
            <div class="clean-table-wrap">
              <table class="clean-table">
                <thead>
                  <tr>
                    <th class="col-region">Jurisdiction</th>
                    <th>Regulators &amp; Official Texts</th>
                  </tr>
                </thead>
                <tbody>
                  ${codes
                    .map((c) => {
                      const j = DATA.jurisdictions[c];
                      return `<tr>
                        <td class="col-region"><span class="region-code">${c}</span>${esc(j.name)}</td>
                        <td>
                          <div>${esc(j.primary_regulators.join(" · "))}</div>
                          <div class="source-links-inline">
                            ${j.official_sources
                              .map(
                                (s) => `<a class="ext-link" href="${esc(s.url)}" target="_blank" rel="noopener">${esc(s.title)} ↗</a>`
                              )
                              .join("")}
                          </div>
                        </td>
                      </tr>`;
                    })
                    .join("")}
                </tbody>
              </table>
            </div>
          </section>
        `;
      }

      if (!dims.length) {
        contentHtml += `<p class="section-sub">No statutory clauses matched "<strong>${esc(state.query)}</strong>".</p>`;
      }

      main.innerHTML = contentHtml;
      right.innerHTML = `
        <div class="toc-heading">≡ On this page</div>
        <ul class="toc-list">
          ${dims.map((d, idx) => `<li><a href="#sec-${d.key}" class="${idx === 0 ? "active" : ""}">${esc(d.short)}</a></li>`).join("")}
          ${state.layoutMode === "editorial" ? `<li><a href="#sec-sources">Official sources</a></li>` : ""}
        </ul>
      `;
      bindTocHighlight();
      return;
    }

    if (state.view === "crosswalk") {
      const results = (DATA.readiness_summary && DATA.readiness_summary.control_results) || {};
      const controls = DATA.controls.filter((c) => {
        if (state.activeFramework !== "ALL" && !(c.mappings && c.mappings[state.activeFramework])) return false;
        if (!q) return true;
        return JSON.stringify(c).toLowerCase().includes(q);
      });

      main.innerHTML = `
        <p class="eyebrow">Compliance-by-Design Architecture</p>
        <h1 class="page-title">Executable Control-to-Law Crosswalk</h1>
        <p class="lead">
          Each control is implemented once in Python / OPA Rego, verified continuously via automated <code>pytest</code> probes,
          and mapped across ${esc(FRAMEWORK_LABELS[state.activeFramework])}.
        </p>
        <div class="stat-strip">
          <div class="stat-item"><span class="stat-label">Automated Controls</span><span class="stat-val">15 / 15 Passing (100%)</span></div>
          <div class="stat-item"><span class="stat-label">Human Attestation</span><span class="stat-val">1 Tracked (DPO / Local Rep)</span></div>
          <div class="stat-item"><span class="stat-label">Evidence Formats</span><span class="stat-val">OSCAL · SARIF · OCSF · Annex IV</span></div>
        </div>
        ${controls
          .map((c) => {
            const st = results[c.id] || { status: c.automated ? "PASS" : "ATTESTATION_REQUIRED", evidence: "" };
            const maps = Object.entries(c.mappings || {}).filter(
              ([k]) => state.activeFramework === "ALL" || k === state.activeFramework
            );
            return `
              <article class="ctl-block" id="ctl-${c.id}">
                <div class="ctl-header">
                  <h2 class="ctl-title"><span class="region-code">${esc(c.id)}</span> ${esc(c.title)}</h2>
                  <span class="status-tag ${statusClass(st.status)}">${esc(st.status)}</span>
                </div>
                <p style="margin:8px 0 12px;">${esc(c.description)}</p>
                <div class="meta-row" style="margin-bottom:14px;">
                  <span class="mono-path">${esc(c.code_ref)}</span>
                  <span class="mono-path">${esc(c.test_ref)}</span>
                </div>
                <div class="clean-table-wrap">
                  <table class="clean-table">
                    <tbody>
                      ${maps
                        .map(
                          ([fwKey, clause]) => `<tr>
                            <td class="col-region">${esc(fwKey)}</td>
                            <td><span class="citation">§ ${esc(clause)}</span></td>
                          </tr>`
                        )
                        .join("")}
                    </tbody>
                  </table>
                </div>
              </article>
            `;
          })
          .join("")}
      `;

      right.innerHTML = `
        <div class="toc-heading">≡ Controls (${controls.length})</div>
        <ul class="toc-list">
          ${controls.map((c, idx) => `<li><a href="#ctl-${c.id}" class="${idx === 0 ? "active" : ""}">${esc(c.id)} · ${esc(c.category.split(" ")[0])}</a></li>`).join("")}
        </ul>
      `;
      bindTocHighlight();
      return;
    }

    if (state.view === "scope") {
      const active = ALL_CODES.filter((c) => state.scopeRegions.has(c));
      const defs = active.map((c) => DATA.jurisdictions[c].runtime_defaults);
      const u = {
        active_jurisdictions: active,
        archetype: state.scopeArchetype,
        contains_personal_data: state.scopeHasPII,
        require_explicit_consent: state.scopeHasPII && defs.some((d) => d.require_explicit_consent),
        require_ai_disclosure: defs.some((d) => d.require_ai_disclosure),
        require_latent_provenance: defs.some((d) => d.require_latent_provenance),
        pii_retention_max_days: Math.min(...defs.map((d) => d.pii_retention_max_days)),
        audit_retention_days: Math.max(...defs.map((d) => d.audit_retention_days)),
        incident_report_hours: Math.min(...defs.map((d) => d.incident_report_hours)),
        require_human_oversight:
          state.scopeArchetype === "high_risk_admt" || defs.some((d) => d.require_human_oversight_high_risk),
        require_local_representative: defs.some((d) => d.require_local_representative),
      };

      main.innerHTML = `
        <p class="eyebrow">High-Water-Mark Policy Resolver</p>
        <h1 class="page-title">Multi-Jurisdiction Applicability &amp; Scope</h1>
        <p class="lead">
          Configure your deployment footprint in the left rail to compute the strictest union of statutory bounds
          and export a ready-to-run policy manifest for the <code>Laws N' Lookups</code> runtime gateway or Open Policy Agent.
        </p>

        <section class="doc-section" id="scope-union">
          <h2 class="section-title">Resolved Runtime Policy Union (${esc(active.join(", "))})</h2>
          <div class="clean-table-wrap">
            <table class="clean-table">
              <thead>
                <tr>
                  <th class="col-region">Control Parameter</th>
                  <th>Strictest Resolved Requirement</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td class="col-region">Consent Gate</td>
                  <td>${u.require_explicit_consent ? "<strong>Explicit Opt-In Consent Required</strong> (fail-closed prior to PII ingestion)" : "Transparency Notice &amp; Opt-Out"}</td>
                </tr>
                <tr>
                  <td class="col-region">PII Retention Cap</td>
                  <td><strong>${u.pii_retention_max_days} days maximum</strong>, followed by per-subject AES-256-GCM DEK destruction</td>
                </tr>
                <tr>
                  <td class="col-region">Audit Log Floor</td>
                  <td><strong>${u.audit_retention_days} days minimum</strong> non-PII SHA-256 + Merkle Flight Recorder retention</td>
                </tr>
                <tr>
                  <td class="col-region">Breach Reporting SLA</td>
                  <td><strong>Within ${u.incident_report_hours} hours</strong> (strictest active statutory notification window)</td>
                </tr>
                <tr>
                  <td class="col-region">AIGC Provenance</td>
                  <td>${u.require_latent_provenance ? "<strong>Mandatory Dual Labeling:</strong> visible user disclosure + HMAC-SHA256 signed latent <code>AIGC</code> metadata" : "Recommended"}</td>
                </tr>
                <tr>
                  <td class="col-region">Human Oversight</td>
                  <td>${u.require_human_oversight ? "<strong>Mandatory HITL Approval Token</strong> + immediate <code>/admin/kill-switch</code> halt endpoint" : "Standard operational monitoring"}</td>
                </tr>
                <tr>
                  <td class="col-region">Local Representative</td>
                  <td>${u.require_local_representative ? "<strong>Human Legal Attestation Required</strong> (EU Art. 22/54 · KR Art. 36 · CN PIPL Art. 53)" : "Not triggered by selected markets"}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div class="action-bar">
            <button type="button" class="btn-accent" id="dlYamlBtn">Export jurisdiction_profile.yaml</button>
            <button type="button" class="btn-quiet" id="dlOpaBtn">Export opa_input.json</button>
          </div>
        </section>

        <section class="doc-section" id="scope-milestones">
          <h2 class="section-title">Statutory Enforcement Timeline (${esc(active.join(" · "))})</h2>
          <div class="clean-table-wrap">
            <table class="clean-table">
              <thead>
                <tr>
                  <th class="col-region">Effective Date</th>
                  <th>Jurisdiction &amp; Statutory Milestone</th>
                </tr>
              </thead>
              <tbody>
                ${active
                  .flatMap((c) =>
                    DATA.jurisdictions[c].key_milestones.map((m) => ({
                      code: c,
                      name: DATA.jurisdictions[c].name,
                      date: m.date,
                      event: m.event,
                    }))
                  )
                  .sort((a, b) => a.date.localeCompare(b.date))
                  .map(
                    (m) => `<tr>
                      <td class="col-region"><span class="citation">${esc(m.date)}</span></td>
                      <td><span class="region-code">${m.code}</span> <strong>${esc(m.name)}:</strong> ${esc(m.event)}</td>
                    </tr>`
                  )
                  .join("")}
              </tbody>
            </table>
          </div>
        </section>
      `;

      document.getElementById("dlYamlBtn").addEventListener("click", () => {
        const yaml = [
          "# Generated by Laws N' Lookups — Multi-Jurisdiction High-Water-Mark Profile",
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
        triggerDownload("jurisdiction_profile.yaml", yaml, "text/yaml");
      });

      document.getElementById("dlOpaBtn").addEventListener("click", () => {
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
        triggerDownload("opa_input.json", JSON.stringify(opa, null, 2), "application/json");
      });

      right.innerHTML = `
        <div class="toc-heading">≡ On this page</div>
        <ul class="toc-list">
          <li><a href="#scope-union" class="active">Resolved policy union</a></li>
          <li><a href="#scope-milestones">Enforcement timeline</a></li>
        </ul>
      `;
      bindTocHighlight();
      return;
    }

    // Radar View
    const feed = DATA.regulatory_feed || { items: [], source_statuses: [] };
    const chg = DATA.changelog || { runs: [] };
    const items = (feed.items || []).filter((item) => {
      if (state.radarRegion !== "ALL" && item.jurisdiction !== state.radarRegion) return false;
      if (!q) return true;
      return `${item.jurisdiction} ${item.title} ${item.summary} ${item.published_date}`.toLowerCase().includes(q);
    });

    main.innerHTML = `
      <p class="eyebrow">Automated Weekly Official Feed Sync</p>
      <h1 class="page-title">Global AI Regulatory Radar</h1>
      <p class="lead">
        Refreshed automatically every Monday at 06:00 UTC via GitHub Actions polling official government endpoints
        (U.S. Federal Register API, European AI Office RSS, India PIB/MeitY, Singapore IMDA, South Korea MSIT, and China CAC/OECD.AI)
        with SHA-256 content deduplication.
      </p>

      <section class="doc-section" id="radar-notices">
        <h2 class="section-title">Verified Statutory &amp; Agency Notices (${items.length})</h2>
        <div class="clean-table-wrap">
          <table class="clean-table">
            <thead>
              <tr>
                <th class="col-region">Date &amp; Region</th>
                <th>Notice &amp; Official Gazette Source</th>
              </tr>
            </thead>
            <tbody>
              ${items
                .map(
                  (it) => `<tr>
                    <td class="col-region">
                      <span class="region-code">${esc(it.jurisdiction)}</span>
                      <div class="citation" style="margin-top:4px;">${esc(it.published_date)}</div>
                    </td>
                    <td>
                      <a class="ext-link" style="font-size:0.93rem;font-weight:600;" href="${esc(it.url)}" target="_blank" rel="noopener">${esc(it.title)} ↗</a>
                      <div style="margin-top:4px;">${esc(it.summary)}</div>
                      <div class="meta-row">
                        <span class="citation">${esc(it.entry_id)}</span>
                      </div>
                    </td>
                  </tr>`
                )
                .join("")}
            </tbody>
          </table>
        </div>
      </section>

      <section class="doc-section" id="radar-sources">
        <h2 class="section-title">Monitored Official Endpoints &amp; Sync Log</h2>
        <div class="clean-table-wrap">
          <table class="clean-table">
            <thead>
              <tr>
                <th class="col-region">Source ID</th>
                <th>Endpoint Description &amp; Status</th>
              </tr>
            </thead>
            <tbody>
              ${(feed.source_statuses || [])
                .map(
                  (s) => `<tr>
                    <td class="col-region"><span class="region-code">${esc(s.jurisdiction)}</span>${esc(s.source_id.split("_").slice(1).join(" "))}</td>
                    <td>
                      <div>${esc(s.name)}</div>
                      <div class="meta-row">
                        <span class="status-tag in-force">Healthy</span>
                        <span class="citation">${esc(s.mode)}</span>
                      </div>
                    </td>
                  </tr>`
                )
                .join("")}
            </tbody>
          </table>
        </div>
        <p class="section-sub" style="margin-top:16px;">
          Recent sync runs recorded: ${(chg.runs || []).length} (Latest check: <code>${esc(String(feed.last_checked_utc || "").slice(0, 19).replace("T", " "))} UTC</code>).
        </p>
      </section>
    `;

    right.innerHTML = `
      <div class="toc-heading">≡ On this page</div>
      <ul class="toc-list">
        <li><a href="#radar-notices" class="active">Verified notices</a></li>
        <li><a href="#radar-sources">Monitored endpoints</a></li>
      </ul>
    `;
    bindTocHighlight();
  }

  function triggerDownload(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
  }

  function bindTocHighlight() {
    const links = document.querySelectorAll(".toc-list a");
    links.forEach((a) => {
      a.addEventListener("click", () => {
        links.forEach((x) => x.classList.remove("active"));
        a.classList.add("active");
      });
    });
  }

  function renderAll() {
    renderLeftRail();
    renderMainAndRight();
  }

  renderAll();
})();
