/* ULTRON SOC composition.
 * Reuses bridge-owned DOM nodes so existing Python/Qt event handlers remain attached.
 */
(() => {
  "use strict";

  if (window.__ultronSocCommandCenterInstalled) return;
  window.__ultronSocCommandCenterInstalled = true;

  const ROOT_ID = "ultron-soc-root";
  const LOGO_URL = "https://static.wikia.nocookie.net/marvelcinematicuniverse/images/6/6a/Ultron_Infobox.jpg/revision/latest?cb=20261116120014";
  const byId = id => document.getElementById(id);

  function moveExistingNode(id, destination) {
    const node = byId(id);
    if (node && destination && node.parentElement !== destination) {
      destination.appendChild(node);
    }
    return node;
  }

  function createMarkup() {
    return [
      '<header class="soc-topbar">',
      '  <div class="soc-brand"><span class="soc-brand-mark" aria-hidden="true">U</span><span>ULTRON AI</span></div>',
      '  <nav class="soc-nav" aria-label="ULTRON workspace">',
      '    <button type="button" data-target="soc-threats" aria-current="page">SOC Analyst AI Hub</button>',
      '    <button type="button" data-target="soc-triage">Autonomous Triage</button>',
      '    <button type="button" data-target="soc-playbook">Playbook Command</button>',
      '    <button type="button" data-target="soc-telemetry">Intelligence Feed</button>',
      '  </nav>',
      '  <div class="soc-status-pill" id="soc-system-status">SYSTEM · WAITING FOR BACKEND</div>',
      '  <div class="soc-analyst">AI-IPDS · SOC</div>',
      '</header>',
      '<main>',
      '  <section class="soc-main" aria-label="ULTRON security operations centre">',
      '    <aside class="soc-panel soc-left" id="soc-threats">',
      '      <div class="soc-panel-head"><h2>ACTIVE THREAT MONITOR</h2><small>LIVE BACKEND EVENTS</small></div>',
      '      <div class="soc-filter-row" aria-label="Filter incidents">',
      '        <button type="button" data-filter="all" aria-pressed="true">All Threats</button>',
      '        <button type="button" data-filter="critical" aria-pressed="false">Critical</button>',
      '        <button type="button" data-filter="high" aria-pressed="false">High</button>',
      '        <button type="button" data-filter="triaged" aria-pressed="false">Triaged</button>',
      '      </div>',
      '      <div id="soc-incident-slot"></div><div id="soc-status-slot"></div>',
      '    </aside>',
      '    <section class="soc-center" aria-label="ULTRON central intelligence core">',
      '      <div class="soc-hud" aria-hidden="true"><span class="soc-hud-tick"></span></div>',
      '      <img class="soc-core-image" alt="ULTRON metallic robotic face" loading="eager">',
      '      <div class="soc-core-fallback" aria-hidden="true">ULTRON</div>',
      '      <div class="soc-core-caption"><h2>ULTRON AI · CORE</h2><p>AI DEFENCE INTELLIGENCE · POLICY-GOVERNED RESPONSE</p></div>',
      '      <div class="soc-core-readout">',
      '        <span>NEURAL CORE: <b id="soc-brain-readout">UNKNOWN</b></span>',
      '        <span>OPEN INCIDENTS: <b id="soc-open-readout">0</b></span>',
      '      </div>',
      '    </section>',
      '    <aside class="soc-panel soc-right" id="soc-playbook">',
      '      <div class="soc-panel-head"><h2>ULTRON AI COPILOT · ACTION CENTER</h2><small>APPROVAL-GATED</small></div>',
      '      <div class="soc-panel-body">',
      '        <p>Review backend-reported incidents, investigate evidence and ask ULTRON to prepare defensive response plans.</p>',
      '        <button type="button" class="soc-execute" id="soc-execute-playbook">⚡ DRAFT CONTAINMENT PLAYBOOK</button>',
      '        <div class="soc-quick-prompts" aria-label="Quick prompts">',
      '          <button type="button" data-prompt="Investigate the latest incident. Summarize observed facts, evidence gaps, confidence and recommended defensive next steps.">Investigate Latest</button>',
      '          <button type="button" data-prompt="Create an evidence preservation checklist for the latest incident. Do not modify evidence.">Evidence Checklist</button>',
      '          <button type="button" data-prompt="Review suspicious source indicators and explain what can and cannot be concluded from available telemetry.">Review IOC</button>',
      '          <button type="button" data-prompt="Draft a least-disruptive containment plan with scope, approval gates, rollback and verification steps. Do not execute it.">Containment Plan</button>',
      '        </div>',
      '        <div id="soc-brain-controls"></div><div id="soc-side-controls"></div>',
      '        <button type="button" class="soc-doc-link" id="soc-open-docs">Open SOC operations documentation</button>',
      '      </div>',
      '    </aside>',
      '  </section>',
      '  <section class="soc-bottom" aria-label="Security intelligence summary">',
      '    <article class="soc-panel">',
      '      <div class="soc-panel-head"><h2>MITRE ATT&CK TACTICS</h2><small>REFERENCE ONLY</small></div>',
      '      <div class="soc-mitre-grid">',
      '        <div class="soc-mitre-item"><b>T1078</b><small>Valid Accounts</small></div>',
      '        <div class="soc-mitre-item"><b>T1021.002</b><small>SMB Shares</small></div>',
      '        <div class="soc-mitre-item"><b>T1059</b><small>Command &amp; Scripting</small></div>',
      '      </div>',
      '    </article>',
      '    <article class="soc-panel">',
      '      <div class="soc-panel-head"><h2>ATTACK PROGRESSION</h2><small>NO SYNTHETIC EVENTS</small></div>',
      '      <div class="soc-timeline">',
      '        <div class="soc-timeline-track">',
      '          <div class="soc-timeline-step"><b>Detection</b><span>Awaiting event</span></div>',
      '          <div class="soc-timeline-step"><b>Investigation</b><span>Awaiting event</span></div>',
      '          <div class="soc-timeline-step"><b>Response</b><span>Approval required</span></div>',
      '        </div>',
      '        Timeline entries appear when supported timestamps arrive from the backend.',
      '      </div>',
      '    </article>',
      '    <article class="soc-panel soc-telemetry-panel" id="soc-telemetry">',
      '      <div class="soc-panel-head"><h2>LIVE EVENT &amp; TELEMETRY</h2><small>BACKEND-REPORTED COUNTS</small></div>',
      '      <div id="soc-metrics-slot" class="soc-telemetry"></div>',
      '      <div class="soc-footer-actions">',
      '        <button type="button" id="soc-refresh-status">Refresh view</button>',
      '        <button type="button" id="soc-open-docs-bottom">SOC Runbook</button>',
      '      </div>',
      '    </article>',
      '  </section>',
      '  <section id="soc-docs-slot" class="soc-docs-slot" aria-label="SOC operations documentation"></section>',
      '</main>'
    ].join("");
  }

  function updateStatusReadouts() {
    const master = byId("altron-master-state")?.textContent || "WAITING FOR BACKEND";
    const brain = byId("altron-brain-state")?.textContent || "UNKNOWN";
    const open = byId("altron-open-incidents")?.textContent || "0";
    const total = byId("altron-total-incidents")?.textContent || "0";

    byId("soc-system-status").textContent =
      "SYSTEM · " + master + " · " + open + " OPEN / " + total + " OBSERVED";
    byId("soc-brain-readout").textContent = brain.toUpperCase();
    byId("soc-open-readout").textContent = open;
    const status = window.__ultronStatusData || {};
    const graph = status.knowledge_graph || {};
    const values = {
      "soc-graph-nodes": graph.node_count ?? 0,
      "soc-graph-edges": graph.edge_count ?? 0,
      "soc-reviewed-cases": status.case_memory?.records ?? 0,
      "soc-learning-mode": status.intelligence_foundation?.adaptive_learning === "review_only_offline_proposals" ? "REVIEW ONLY" : "LIMITED"
    };
    Object.entries(values).forEach(([id, value]) => {
      const node = byId(id);
      if (node) node.textContent = String(value);
    });
  }

  function bindNavigation(root) {
    root.querySelectorAll(".soc-nav button").forEach(button => {
      button.addEventListener("click", () => {
        root.querySelectorAll(".soc-nav button").forEach(item => {
          item.removeAttribute("aria-current");
        });
        button.setAttribute("aria-current", "page");

        const target = byId(button.dataset.target);
        if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });

        if (button.dataset.target === "soc-triage") byId("altron-investigate-btn")?.focus();
        if (button.dataset.target === "soc-playbook") byId("altron-task-input")?.focus();
      });
    });
  }

  function bindIncidentFilters(root) {
    root.querySelectorAll(".soc-filter-row button").forEach(button => {
      button.addEventListener("click", () => {
        root.querySelectorAll(".soc-filter-row button").forEach(item => {
          item.setAttribute("aria-pressed", "false");
        });
        button.setAttribute("aria-pressed", "true");

        const filter = button.dataset.filter;
        root.querySelectorAll("#altron-incident-list .altron-incident").forEach(card => {
          const text = card.textContent.toLowerCase();
          const matches = filter === "all" ||
            (filter === "critical" && text.includes("critical")) ||
            (filter === "high" && text.includes("high")) ||
            (filter === "triaged" && /\b(triaged|contained|resolved)\b/.test(text));
          card.hidden = !matches;
        });
      });
    });
  }

  function bindCopilotActions(root) {
    root.querySelectorAll("[data-prompt]").forEach(button => {
      button.addEventListener("click", () => {
        const input = byId("altron-task-input");
        if (!input) return;
        input.value = button.dataset.prompt;
        input.focus();
      });
    });

    byId("soc-execute-playbook")?.addEventListener("click", () => {
      const input = byId("altron-task-input");
      if (!input) return;
      input.value = "Draft a least-disruptive containment playbook for the latest incident. Include evidence, affected scope, approval gates, rollback and verification. Do not execute containment actions.";
      input.focus();
      input.scrollIntoView({ behavior: "smooth", block: "center" });
    });

    const openDocs = () => {
      if (typeof window.altronOpenDocs === "function") window.altronOpenDocs();
    };
    byId("soc-open-docs")?.addEventListener("click", openDocs);
    byId("soc-open-docs-bottom")?.addEventListener("click", openDocs);
    byId("soc-refresh-status")?.addEventListener("click", updateStatusReadouts);
  }

  function assembleCommandCenter() {
    const tab = byId("tab-altron");
    const legacy = tab?.querySelector(".altron-command-shell");
    if (!tab || !legacy || byId(ROOT_ID)) return;

    const root = document.createElement("div");
    root.id = ROOT_ID;
    root.innerHTML = createMarkup();
    legacy.insertAdjacentElement("beforebegin", root);

    const statusCard = legacy.querySelector(".altron-status-card");
    const metrics = legacy.querySelector(".altron-metrics");
    const brainPanel = legacy.querySelector(".altron-command-bottom > .altron-panel");
    const sideStack = legacy.querySelector(".altron-side-stack");
    const docsPanel = legacy.querySelector("article.altron-panel[style*='margin-top']");

    moveExistingNode("altron-incident-list", byId("soc-incident-slot"));

    if (statusCard) {
      moveExistingNode("altron-master-state", statusCard);
      moveExistingNode("altron-brain-state", statusCard);
      moveExistingNode("altron-open-incidents", statusCard);
      moveExistingNode("altron-total-incidents", statusCard);
      byId("soc-status-slot").appendChild(statusCard);
      const heading = statusCard.querySelector("h3");
      if (heading) heading.textContent = "LIVE DEFENCE STATUS";
    }

    if (metrics) byId("soc-metrics-slot").appendChild(metrics);
    if (brainPanel) {
      brainPanel.id = "soc-triage";
      byId("soc-brain-controls").appendChild(brainPanel);
    }
    if (sideStack) byId("soc-side-controls").appendChild(sideStack);
    if (docsPanel) byId("soc-docs-slot").appendChild(docsPanel);

    legacy.remove();

    const image = root.querySelector(".soc-core-image");
    const fallback = root.querySelector(".soc-core-fallback");
    image.addEventListener("error", () => {
      image.hidden = true;
      fallback.style.display = "grid";
    }, { once: true });
    image.src = LOGO_URL;

    bindNavigation(root);
    bindIncidentFilters(root);
    bindCopilotActions(root);
    updateStatusReadouts();

    const observer = new MutationObserver(updateStatusReadouts);
    ["altron-master-state", "altron-brain-state", "altron-open-incidents", "altron-total-incidents"]
      .forEach(id => {
        const node = byId(id);
        if (node) observer.observe(node, {
          childList: true,
          characterData: true,
          subtree: true
        });
      });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", assembleCommandCenter, { once: true });
  } else {
    assembleCommandCenter();
  }
})();