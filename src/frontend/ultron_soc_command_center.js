/* ULTRON SOC composition.
 * Reuses bridge-owned DOM nodes so existing Python/Qt event handlers remain attached.
 */
(() => {
  "use strict";

  if (window.__ultronSocCommandCenterInstalled) return;
  window.__ultronSocCommandCenterInstalled = true;

  const ROOT_ID = "ultron-soc-root";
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
      '    <button type="button" data-target="soc-command-centre" aria-current="page">Command Centre</button>',
      '    <button type="button" data-target="soc-threats">Autonomous Triage</button>',
      '    <button type="button" data-target="soc-playbook">Playbook Command</button>',
      '    <button type="button" data-target="soc-approvals">Approvals</button>',
      '  </nav>',
      '  <div class="soc-status-pill" id="soc-system-status">SYSTEM · WAITING FOR BACKEND</div>',
      '  <div class="soc-analyst">AI-IPDS · SOC</div>',
      '</header>',
      '<section class="soc-welcome" aria-labelledby="soc-ultron-welcome-title">',
      '  <div><span class="soc-eyebrow">AI-POWERED DEFENCE WORKSPACE</span><h1 id="soc-ultron-welcome-title">Your security command centre.</h1><p>Review what the backend has observed, understand the evidence, and prepare a safe response. ULTRON does not bypass operator approvals.</p></div>',
      '  <div class="soc-welcome-note"><strong>How to use this view</strong><span>1. Review threats</span><span>2. Investigate evidence</span><span>3. Approve only what you trust</span></div>',
      '</section>',
      '<div class="soc-command-body">',
      '  <section class="soc-main" aria-label="ULTRON security operations centre">',
      '    <aside class="soc-panel soc-left" id="soc-threats">',
      '      <div class="soc-panel-head"><div><h2>Threats to review</h2><p>Backend-reported incidents and triage status.</p></div><small>LIVE BACKEND EVENTS</small></div>',
      '      <div class="soc-filter-row" aria-label="Filter incidents">',
      '        <button type="button" data-filter="all" aria-pressed="true">All Threats</button>',
      '        <button type="button" data-filter="critical" aria-pressed="false">Critical</button>',
      '        <button type="button" data-filter="high" aria-pressed="false">High</button>',
      '        <button type="button" data-filter="triaged" aria-pressed="false">Triaged</button>',
      '      </div>',
      '      <div id="soc-incident-slot"></div><div id="soc-status-slot"></div>',
      '    </aside>',
      '    <section class="soc-center" id="soc-command-centre" aria-label="ULTRON central intelligence core">',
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
      '      <div class="soc-panel-head"><div><h2>ULTRON Copilot</h2><p>Ask for analysis or prepare a defensive plan.</p></div><small>APPROVAL-GATED</small></div>',
      '      <div class="soc-panel-body">',
      '        <p class="soc-copilot-intro">ULTRON can help explain an incident, organise evidence and draft a response. It will not silently execute a containment action.</p>',
      '        <button type="button" class="soc-execute" id="soc-execute-playbook">⚡ DRAFT CONTAINMENT PLAYBOOK</button>',
      '        <div class="soc-quick-prompts" aria-label="Quick prompts">',
      '          <button type="button" data-prompt="Investigate the latest incident. Summarize observed facts, evidence gaps, confidence and recommended defensive next steps.">Investigate Latest</button>',
      '          <button type="button" data-prompt="Create an evidence preservation checklist for the latest incident. Do not modify evidence.">Evidence Checklist</button>',
      '          <button type="button" data-prompt="Review suspicious source indicators and explain what can and cannot be concluded from available telemetry.">Review IOC</button>',
      '          <button type="button" data-prompt="Draft a least-disruptive containment plan with scope, approval gates, rollback and verification steps. Do not execute it.">Containment Plan</button>',
      '        </div>',
      '        <div id="soc-brain-controls"></div><div id="soc-side-controls"></div>',
      '        <button type="button" class="soc-doc-link" id="soc-open-docs">Show SOC operations runbook location</button>',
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
      '      <div class="soc-panel-head"><h2>BACKEND SERVICE READINESS</h2><small>LIVE BACKEND STATUS</small></div>',
      '      <div id="soc-metrics-slot" class="soc-telemetry"></div>',
      '      <div class="soc-footer-actions">',
      '        <button type="button" id="soc-refresh-status">Refresh view</button>',
      '        <button type="button" id="soc-open-docs-bottom">Show runbook location</button>',
      '      </div>',
      '    </article>',
      '  </section>',
      '  <section id="soc-honeypot" class="soc-intelligence-panel" aria-label="Honeypot controls">',
      '    <div class="soc-panel soc-honeypot-workflow">',
      '      <div class="soc-panel-head"><h2>HONEYPOT / DECEPTION SENSOR</h2><small>CONFIGURED LISTENERS · OPERATOR CONTROLLED</small></div>',
      '      <div class="soc-honeypot-grid">',
      '        <article><span class="soc-module-label">BACKEND REPORTED STATE</span><strong id="soc-honeypot-state">WAITING FOR BACKEND</strong><p id="soc-honeypot-ports">Configured ports will appear when backend status is received.</p><div class="soc-inline-actions"><button type="button" id="soc-honeypot-start" disabled>Start configured listeners</button><button type="button" id="soc-honeypot-stop" disabled>Stop listeners</button></div><p id="soc-honeypot-message" role="status" aria-live="polite">Starting the honeypot requires ULTRON to be enabled.</p></article>',
      '        <article><span class="soc-module-label">SAFETY BOUNDARY</span><h3>Configured ports only</h3><p>The dashboard can start or stop backend-configured honeypot listeners. It does not accept arbitrary ports or expose public scan targets.</p><p>Listener state is refreshed from backend status; a submitted command is not proof that a listener started or stopped.</p></article>',
      '      </div>',
      '    </div>',
      '  </section>',
      '  <section id="soc-redteam" class="soc-intelligence-panel" aria-label="Red-team planning status">',
      '    <div class="soc-panel soc-redteam-workflow">',
      '      <div class="soc-panel-head"><h2>RED-TEAM PLANNING</h2><small>AUTHORIZED SCOPE · READ ONLY</small></div>',
      '      <div class="soc-redteam-grid"><article><span class="soc-module-label">CONFIGURED SCOPE ENTRIES</span><strong id="soc-redteam-scope-count">Not reported</strong><p>Count supplied by backend policy status.</p></article><article><span class="soc-module-label">DASHBOARD AVAILABILITY</span><strong>PLANNING VIEW ONLY</strong><p>The current dashboard bridge does not expose a red-team assessment execution action. This panel displays scope status only and cannot launch assessments.</p></article></div>',
      '    </div>',
      '  </section>',
      '  <section id="soc-approvals" class="soc-intelligence-panel" aria-label="Operator approval queue">',
      '    <div class="soc-panel soc-approval-workflow">',
      '      <div class="soc-panel-head"><h2>OPERATOR APPROVAL QUEUE</h2><small>EXPLICIT HUMAN DECISION REQUIRED</small><button type="button" id="soc-approval-refresh">Refresh approvals</button></div>',
      '      <div id="soc-approval-list" aria-live="polite"><p class="altron-empty">Loading pending approvals from backend…</p></div>',
      '      <p class="soc-intelligence-note">Approving a request executes only the backend-validated action shown on that request. Rejecting records the operator decision. Expired or previously processed requests are rejected by the backend.</p>',
      '    </div>',
      '  </section>',
      '  <section id="soc-intelligence" class="soc-intelligence-panel" aria-label="Evidence and learning review">',
      '    <div class="soc-panel soc-intelligence-workflow">',
      '      <div class="soc-panel-head"><h2>OPERATOR EVIDENCE &amp; LEARNING REVIEW</h2><small>HUMAN CONTROLLED</small></div>',
      '      <div class="soc-workflow-grid">',
      '        <section><h3>ATTACH EVIDENCE REFERENCE</h3>',
      '          <label>Incident ID<input id="soc-evidence-incident" maxlength="80" autocomplete="off"></label>',
      '          <label>Reference ID<input id="soc-evidence-id" maxlength="160" autocomplete="off"></label>',
      '          <label>Evidence kind<input id="soc-evidence-kind" value="artifact" maxlength="40"></label>',
      '          <label>Source label<input id="soc-evidence-source" value="operator_attached" maxlength="80"></label>',
      '          <label>SHA-256 (optional)<input id="soc-evidence-sha256" maxlength="64" autocomplete="off"></label>',
      '          <label>Description<input id="soc-evidence-description" maxlength="240"></label>',
      '          <label>Operator<input id="soc-evidence-actor" value="operator" maxlength="80"></label>',
      '          <button type="button" id="soc-evidence-attach">Attach metadata reference</button>',
      '          <button type="button" id="soc-evidence-list">List incident references</button>',
      '          <pre id="soc-evidence-result" aria-live="polite">Evidence references are metadata pointers only. Do not paste evidence contents or secrets.</pre>',
      '        </section>',
      '        <section><h3>LEARNING PROPOSAL REVIEW</h3>',
      '          <button type="button" id="soc-learning-refresh">Generate / refresh candidates</button>',
      '          <button type="button" id="soc-learning-list">Load saved proposals</button>',
      '          <label>Proposal ID<input id="soc-learning-id" maxlength="64" autocomplete="off"></label>',
      '          <label>Reviewer<input id="soc-learning-reviewer" value="operator" maxlength="80"></label>',
      '          <label>Review / rollback rationale<input id="soc-learning-rationale" maxlength="500"></label>',
      '          <div class="soc-inline-actions"><button type="button" id="soc-learning-approve">Approve proposal</button><button type="button" id="soc-learning-reject">Reject proposal</button><button type="button" id="soc-learning-rollback">Rollback approval</button></div>',
      '          <h4>Offline evaluation record</h4>',
      '          <label>Dataset ID<input id="soc-learning-dataset" maxlength="120"></label>',
      '          <label>Sample count<input id="soc-learning-samples" type="number" min="1" max="1000000" placeholder="Required sample count"></label>',
      '          <div class="soc-inline-actions"><label>Precision<input id="soc-learning-precision" type="number" min="0" max="1" step="0.001" placeholder="0–1"></label><label>Recall<input id="soc-learning-recall" type="number" min="0" max="1" step="0.001" placeholder="0–1"></label><label>F1<input id="soc-learning-f1" type="number" min="0" max="1" step="0.001" placeholder="0–1"></label></div>',
      '          <label>Evaluator<input id="soc-learning-evaluator" value="operator" maxlength="80"></label>',
      '          <label>Evaluation summary<input id="soc-learning-summary" maxlength="500"></label>',
      '          <button type="button" id="soc-learning-evaluate">Record offline evaluation</button>',
      '          <pre id="soc-learning-result" aria-live="polite">Approval records a proposal decision only. It never deploys or changes a detection rule.</pre>',
      '        </section>',
      '      </div>',
      '      <p id="soc-specialist-roles" class="soc-intelligence-note">SPECIALISTS · WAITING FOR BACKEND</p>',
      '      <p class="soc-intelligence-note">Evidence is never uploaded or copied into this form. Learning approvals are review records only; rollback changes proposal status and does not revert live detection logic because no live changes are applied.</p>',
      '    </div>',
      '  </section>',
      '  <section id="soc-investigations" class="soc-investigation-panel" aria-label="Investigation intelligence">',
      '    <div class="soc-panel soc-investigation-workflow">',
      '      <div class="soc-panel-head"><h2>INVESTIGATION INTELLIGENCE</h2><small>READ-ONLY · EVIDENCE-LINKED</small></div>',
      '      <div class="soc-investigation-grid">',
      '        <section><h3>CASE INVESTIGATION</h3>',
      '          <label>Incident ID<input id="soc-investigation-id" maxlength="80" autocomplete="off" placeholder="Paste persisted incident ID"></label>',
      '          <button type="button" id="soc-investigation-run">Run investigation</button>',
      '          <label>Report format<select id="soc-investigation-report-type"><option value="technical">Technical</option><option value="executive">Executive</option><option value="audit">Audit</option></select></label>',
      '          <button type="button" id="soc-investigation-report">Generate report</button>',
      '        </section>',
      '        <section><h3>BOUNDED THREAT HUNT</h3>',
      '          <label>Search persisted incident metadata<input id="soc-threat-hunt-query" maxlength="160" autocomplete="off" placeholder="e.g. SQL injection or 203.0.113.10"></label>',
      '          <button type="button" id="soc-threat-hunt-run">Search incidents</button>',
      '          <p>Search is limited to the newest 250 normalized incident records. No arbitrary SQL, shell, external search or live host query is performed.</p>',
      '        </section>',
      '      </div>',
      '      <pre id="soc-investigation-result" aria-live="polite">Investigation output will show observed facts, timeline, hypotheses, root-cause candidates, evidence gaps and limitations. Missing telemetry is never treated as proof of absence.</pre>',
      '    </div>',
      '  </section>',
      '  <section id="soc-detection" class="soc-detection-panel" aria-label="Behavioural detection intelligence">',
      '    <div class="soc-panel soc-detection-workflow">',
      '      <div class="soc-panel-head"><h2>TELEMETRY &amp; BEHAVIOURAL DETECTION</h2><small>EXPLAINABLE · ADVISORY ONLY</small></div>',
      '      <p>Collect read-only endpoint metadata, scan explicitly configured integrity roots, or submit normalized identity/cloud/provider events. Do not include usernames, command lines, raw file paths, packet payloads, credentials or file contents.</p>',
      '      <div class="soc-detection-grid">',
      '        <section><h3>NORMALIZED EVENT INTAKE</h3>',
      '          <label>Event JSON<textarea id="soc-detection-event" rows="14" spellcheck="false" placeholder="Paste a normalized event from a trusted telemetry source. No sample event is preloaded."></textarea></label>',
      '          <button type="button" id="soc-detection-submit">Analyze event</button>',
      '        </section>',
      '        <section><h3>SUPPORTED DETECTION FAMILIES</h3>',
      '          <ul><li>Identity password-spray patterns</li><li>Remote administration and lateral-movement signals</li><li>Ransomware-like file-operation bursts (metadata only)</li><li>Large egress to a new destination and host baseline deviations</li><li>Office-to-script process chains</li><li>Sensitive cloud audit actions</li><li>Insider sensitive-data access bursts</li><li>Vulnerability exposure prioritization</li><li>Security-posture regressions</li></ul>',
      '          <div class="soc-endpoint-monitor-controls"><button type="button" id="soc-endpoint-monitor-start">Start read-only monitoring</button><button type="button" id="soc-endpoint-monitor-stop" disabled>Stop monitoring</button><button type="button" id="soc-endpoint-monitor-refresh">Refresh monitor status</button></div>',
      '          <p id="soc-endpoint-monitor-status" role="status" aria-live="polite">Endpoint monitoring status has not been received.</p>',
      '          <button type="button" id="soc-endpoint-collect">Collect endpoint telemetry once</button>',
      '          <label>Configured integrity paths (one relative path per line)<textarea id="soc-integrity-paths" rows="3" placeholder="etc/important.conf"></textarea></label>',
      '          <button type="button" id="soc-integrity-scan">Scan configured integrity paths</button>',
      '          <pre id="soc-endpoint-result" aria-live="polite">Endpoint telemetry has not been collected in this session.</pre>',
      '          <pre id="soc-integrity-result" aria-live="polite">File-integrity scans require enabled, explicitly allowlisted roots.</pre>',
      '          <p>Collection is operator-triggered and read-only. Linux auth-log coverage is best-effort; Windows Security Event Log and external provider connectors require separate configuration. Restart clears behavioural baselines. Findings never authorize response.</p>',
      '          <pre id="soc-detection-status">Waiting for backend status…</pre>',
      '        </section>',
      '      </div>',
      '      <pre id="soc-detection-result" aria-live="polite">Detection findings and linked incident IDs will appear here.</pre>',
      '    </div>',
      '  </section>',
      '  <section id="soc-engineering" class="soc-engineering-panel" aria-label="Detection engineering and validation">',
      '    <div class="soc-panel soc-engineering-workflow">',
      '      <div class="soc-panel-head"><h2>DETECTION ENGINEERING WORKBENCH</h2><small>AI-ASSISTED · VERSIONED · GUARDED DEPLOYMENT</small></div>',
      '      <p>Draft Sigma, YARA or Suricata candidates with the configured AI provider, validate with native engines, then explicitly approve deployment. AI output is untrusted and never deploys without native validation and reviewer approval.</p>',
      '      <div class="soc-engineering-grid">',
      '        <section><h3>AI RULE DRAFTING</h3>',
      '          <label>Detection goal<textarea id="soc-rule-request" rows="3" maxlength="1000" placeholder="Describe the behavior to detect; avoid secrets and raw production data."></textarea></label>',
      '          <label>Sanitized evidence context (optional)<textarea id="soc-rule-context" rows="3" maxlength="3000" placeholder="Use minimal sanitized telemetry context."></textarea></label>',
      '          <button type="button" id="soc-rule-draft">Generate AI candidate</button>',
      '          <p>AI drafting requires AI to be enabled in Sentinel settings. The model has no system-action tools; output is a candidate only.</p>',
      '        </section>',
      '        <section><h3>CANDIDATE RULE</h3>',
      '          <label>Rule name<input id="soc-rule-name" maxlength="120" placeholder="Descriptive rule name"></label>',
      '          <label>Format<select id="soc-rule-format"><option value="sigma">Sigma</option><option value="yara">YARA</option><option value="suricata">Suricata</option></select></label>',
      '          <label>Candidate rule text<textarea id="soc-rule-content" rows="12" maxlength="65536" spellcheck="false" placeholder="Paste candidate rule text; never paste secrets or production data."></textarea></label>',
      '          <button type="button" id="soc-rule-create">Save candidate version 1</button>',
      '          <label>Candidate ID<input id="soc-rule-id" maxlength="64" autocomplete="off" placeholder="Returned candidate UUID"></label>',
      '          <label>Trusted Suricata config path (Suricata only)<input id="soc-suricata-config" maxlength="512" placeholder="/etc/suricata/suricata.yaml"></label>\n          <div class="soc-engineering-actions"><button type="button" id="soc-rule-revise">Save as next version</button><button type="button" id="soc-rule-validate">Structural lint</button><button type="button" id="soc-rule-native-validate">Native validate / compile</button><button type="button" id="soc-rule-list">List candidates</button></div>',
      '          <label>Reviewer<input id="soc-rule-reviewer" maxlength="80" value="operator"></label>',
      '          <label>Review / rollback rationale<input id="soc-rule-rationale" maxlength="500" placeholder="Required review reason"></label>',
      '          <div class="soc-engineering-actions"><button type="button" id="soc-rule-approve">Approve for export only</button><button type="button" id="soc-rule-approve-deploy">Approve &amp; deploy</button><button type="button" id="soc-rule-reject">Reject</button></div>',
      '          <div class="soc-engineering-actions"><button type="button" id="soc-rule-deploy-retry">Deploy approved candidate</button><button type="button" id="soc-rule-deployment-rollback">Rollback latest deployment</button></div>',
      '          <label>Earlier version to restore<input id="soc-rule-version" type="number" min="1" max="1000" value="1"></label>',
      '          <button type="button" id="soc-rule-rollback">Create rollback version</button>',
      '        </section>',
      '        <section><h3>DEPLOYMENT POLICY</h3>',
      '          <label><input id="soc-rule-deployment-enabled" type="checkbox"> Enable managed rule deployment</label>',
      '          <label><input id="soc-rule-auto-deploy" type="checkbox"> Auto-deploy AI drafts after native validation</label>',
      '          <label>Dedicated managed rule directory<input id="soc-rule-deployment-root" maxlength="512" placeholder="/var/lib/ultron/managed-rules"></label>',
      '          <label><input id="soc-rule-suricata-reload" type="checkbox"> Reload Suricata after publishing Suricata rules</label>',
      '          <label>Suricata control socket<input id="soc-rule-suricata-socket" maxlength="512" placeholder="/run/suricata/suricata-command.socket"></label>',
      '          <label>suricatasc binary<input id="soc-rule-suricatasc" maxlength="512" value="/usr/bin/suricatasc"></label>',
      '          <button type="button" id="soc-rule-deployment-save">Save deployment policy</button>',
      '          <p>Deployment is off by default. Optional AI auto-deploy skips per-rule reviewer approval only for the current AI-generated version after native validation; parser success does not prove detection accuracy. Use only in a controlled rules environment. Sigma/YARA are published to the managed directory; Suricata reload is separately opt-in.</p>',
      '        </section>',
      '        <section><h3>OFFLINE REGRESSION FIXTURES</h3>',
      '          <label>Dataset label<input id="soc-validation-label" maxlength="120" placeholder="Name of your labelled dataset"></label>',
      '          <label>Labelled scenarios JSON<textarea id="soc-validation-scenarios" rows="8" spellcheck="false" placeholder="Paste labelled scenarios from your offline evaluation dataset."></textarea></label>',
      '          <button type="button" id="soc-validation-run">Run offline fixture evaluation</button>',
      '          <p>Fixture metrics apply to existing built-in behavioural detectors, not pasted Sigma/YARA/Suricata candidate rules. No hosts are contacted, no scans run and no response actions occur.</p>',
      '          <pre id="soc-engineering-status">Waiting for backend status…</pre>',
      '        </section>',
      '      </div>',
      '      <pre id="soc-engineering-result" aria-live="polite">Candidate rules, validation reports, review records and fixture metrics appear here.</pre>',
      '      <p>Native validation runs only a local parser/compiler or Suricata test mode; it does not inspect live traffic or execute samples. The malware-analysis runner remains disabled by default and requires a dedicated disposable host. Deployment writes only into the configured managed directory; optional Suricata reload is bounded and local. Review every candidate and keep a known-good rollback path.</p>',
      '    </div>',
      '  </section>',
      '  <section id="soc-docs-slot" class="soc-docs-slot" aria-label="SOC operations documentation"></section>',
      '</div>'
    ].join("");
  }

  function renderIncidentQueue() {
    const host = byId("soc-incident-slot");
    if (!host) return;
    const state = window.SOC?.state || {};
    const incidents = (state.tasks || []).filter(item => item && item.kind === "incident").slice(0, 30);
    host.replaceChildren();
    if (!incidents.length) {
      const empty = document.createElement("p");
      empty.className = "altron-empty";
      empty.textContent = "No persisted ULTRON incidents have been received from the backend.";
      host.appendChild(empty);
      return;
    }
    for (const incident of incidents) {
      const card = document.createElement("article");
      card.className = "altron-incident";
      const heading = document.createElement("b");
      heading.textContent = String(incident.severity || "UNKNOWN") + " · " + String(incident.category || incident.signature || "Security incident");
      const meta = document.createElement("small");
      meta.textContent = [incident.source_ip || "source unavailable", incident.timestamp || incident.created_at || "timestamp unavailable", incident.status || "open"].join(" · ");
      const detail = document.createElement("p");
      detail.textContent = String(incident.id || "incident ID unavailable") + " · score " + String(incident.threat_score ?? "not scored");
      const actions = document.createElement("div");
      actions.className = "soc-incident-actions";
      const investigate = document.createElement("button");
      investigate.type = "button";
      investigate.textContent = "Investigate";
      investigate.dataset.socInvestigate = String(incident.id || "");
      actions.appendChild(investigate);

      const request = document.createElement("details");
      request.className = "soc-block-request";
      const summary = document.createElement("summary");
      summary.textContent = "Request temporary block approval";
      request.appendChild(summary);
      const form = document.createElement("form");
      form.dataset.socBlockForm = String(incident.id || "");
      const durationLabel = document.createElement("label");
      durationLabel.textContent = "Block duration";
      const duration = document.createElement("select");
      duration.name = "duration_seconds";
      [[300,"5 minutes"],[600,"10 minutes"],[900,"15 minutes"],[1800,"30 minutes"],[3600,"60 minutes"]].forEach(([seconds,label]) => {
        const option = document.createElement("option");
        option.value = String(seconds);
        option.textContent = label;
        duration.appendChild(option);
      });
      durationLabel.appendChild(duration);
      const reasonLabel = document.createElement("label");
      reasonLabel.textContent = "Reason for request";
      const reason = document.createElement("input");
      reason.name = "reason";
      reason.type = "text";
      reason.maxLength = 500;
      reason.minLength = 5;
      reason.required = true;
      reason.placeholder = "Explain the evidence supporting this request";
      reasonLabel.appendChild(reason);
      const submit = document.createElement("button");
      submit.type = "submit";
      submit.textContent = "Send for approval";
      const enabled = state.ultronStatus?.enabled === true || state.enabled === true;
      duration.disabled = !enabled;
      reason.disabled = !enabled;
      submit.disabled = !enabled || !incident.id;
      const note = document.createElement("small");
      note.className = "soc-block-request-note";
      note.textContent = enabled
        ? "This creates an approval request only. No firewall change occurs until an operator approves it."
        : "Enable ULTRON to request a response approval.";
      form.append(durationLabel, reasonLabel, submit, note);
      request.appendChild(form);
      actions.appendChild(request);
      card.append(heading, meta, detail, actions);
      host.appendChild(card);
    }
  }

  function renderReadiness(status) {
    const host = byId("soc-metrics-slot");
    if (!host) return;
    host.replaceChildren();
    const readiness = status.operational_readiness || {};
    const summary = readiness.summary || {};
    const line = document.createElement("p");
    line.className = "soc-readiness-summary";
    line.textContent = "Backend readiness: " + String(readiness.health || "waiting") + " · " + String(summary.available_count ?? 0) + "/" + String(summary.component_count ?? 0) + " components available · " + String(summary.pending_approvals ?? status.pending_approvals ?? 0) + " pending approvals";
    host.appendChild(line);
    const grid = document.createElement("div");
    grid.className = "soc-readiness-grid";
    for (const item of (Array.isArray(readiness.components) ? readiness.components : [])) {
      const card = document.createElement("article");
      card.className = "soc-readiness-item";
      const label = document.createElement("strong");
      label.textContent = String(item.label || item.id || "Backend component");
      const state = document.createElement("span");
      state.className = "soc-readiness-state " + String(item.state || "unknown").replace(/[^a-z-]/g, "");
      state.textContent = String(item.state || "unknown").toUpperCase();
      const detail = document.createElement("small");
      detail.textContent = String(item.detail || "");
      card.append(label, state, detail);
      grid.appendChild(card);
    }
    host.appendChild(grid);
    if (!grid.children.length) {
      const empty = document.createElement("p");
      empty.className = "altron-empty";
      empty.textContent = "Waiting for the backend readiness snapshot.";
      host.appendChild(empty);
    }
  }

  function updateStatusReadouts() {
    const state = window.SOC?.state || {};
    const statusData = state.ultronStatus || window.__ultronStatusData || {};
    window.__ultronStatusData = statusData;
    const statusReceived = Object.keys(statusData).length > 0;
    const incidents = (state.tasks || []).filter(item => item && item.kind === "incident");
    const open = incidents.filter(item => !["closed", "resolved"].includes(String(item.status || "").toLowerCase())).length;
    const total = incidents.length;
    const master = statusData.enabled === true ? "ON" : statusData.enabled === false ? "OFF" : "UNKNOWN";
    const corePanel = byId("soc-command-centre");
    if (corePanel) corePanel.classList.toggle("is-enabled", statusData.enabled === true);
    const brain = statusData.agent_mode || "UNKNOWN";
    const system = byId("soc-system-status");
    if (system) system.textContent = statusReceived
      ? "SYSTEM · ULTRON " + master + " · " + String(statusData.operational_readiness?.health || "WAITING") + " · " + open + " OPEN / " + total + " OBSERVED"
      : "SYSTEM · WAITING FOR BACKEND";
    if (byId("soc-brain-readout")) byId("soc-brain-readout").textContent = String(brain).toUpperCase();
    if (byId("soc-open-readout")) byId("soc-open-readout").textContent = statusReceived ? String(open) : "—";
    const graph = statusData.knowledge_graph || {};
    const values = {
      "soc-graph-nodes": statusReceived ? graph.node_count ?? 0 : "—",
      "soc-graph-edges": statusReceived ? graph.edge_count ?? 0 : "—",
      "soc-reviewed-cases": statusReceived ? statusData.case_memory?.records ?? 0 : "—",
      "soc-learning-mode": !statusReceived ? "WAITING" : statusData.intelligence_foundation?.adaptive_learning === "review_only_offline_proposals" ? "REVIEW ONLY" : "LIMITED"
    };
    Object.entries(values).forEach(([id, value]) => { const node = byId(id); if (node) node.textContent = String(value); });
    const deployment = statusData.rule_deployment || {};
    const deploymentEnabled = byId("soc-rule-deployment-enabled");
    const deploymentRoot = byId("soc-rule-deployment-root");
    const autoDeploy = byId("soc-rule-auto-deploy");
    const suricataReload = byId("soc-rule-suricata-reload");
    const suricataSocket = byId("soc-rule-suricata-socket");
    const suricatasc = byId("soc-rule-suricatasc");
    if (deploymentEnabled) deploymentEnabled.checked = deployment.deployment_enabled === true;
    if (autoDeploy) autoDeploy.checked = deployment.auto_deploy_enabled === true;
    if (deploymentRoot && deployment.managed_directory) deploymentRoot.value = deployment.managed_directory;
    if (suricataReload) suricataReload.checked = deployment.suricata_runtime_reload_enabled === true;
    if (suricataSocket && deployment.suricata_socket) suricataSocket.value = deployment.suricata_socket;
    if (suricatasc && deployment.suricatasc_path) suricatasc.value = deployment.suricatasc_path;
    const engineeringStatus = byId("soc-engineering-status");
    if (engineeringStatus && statusData.detection_engineering) engineeringStatus.textContent = JSON.stringify({detection_engineering:statusData.detection_engineering,rule_deployment:deployment}, null, 2);
    const detectionStatus = byId("soc-detection-status");
    if (detectionStatus && statusData.detection_intelligence) detectionStatus.textContent = JSON.stringify({detection:statusData.detection_intelligence,endpoint_telemetry:statusData.endpoint_telemetry || {available:false}}, null, 2);
    const specialistNode = byId("soc-specialist-roles");
    if (specialistNode) {
      const specialists = statusData.agent_orchestration?.specialists || [];
      specialistNode.textContent = specialists.length ? "SPECIALIST ROLES · " + specialists.map(item => item.name).join(" · ").toUpperCase() : "SPECIALIST ROLES · WAITING FOR BACKEND";
    }
    renderIncidentQueue();
    renderReadiness(statusData);
    const active = statusData.honeypot_active === true;
    const stateNode = byId("soc-honeypot-state");
    if (stateNode) {
      stateNode.textContent = typeof statusData.honeypot_active === "boolean" ? (active ? "ACTIVE" : "STOPPED") : "WAITING FOR BACKEND";
      stateNode.dataset.state = active ? "active" : "stopped";
    }
    const portsNode = byId("soc-honeypot-ports");
    if (portsNode) {
      const ports = Array.isArray(statusData.honeypot_ports) ? statusData.honeypot_ports : [];
      portsNode.textContent = ports.length ? "Backend-reported ports: " + ports.join(", ") : "No configured listener ports reported.";
    }
    const startButton = byId("soc-honeypot-start");
    const stopButton = byId("soc-honeypot-stop");
    if (startButton) startButton.disabled = statusData.enabled !== true || active;
    if (stopButton) stopButton.disabled = !active;
    const scopeNode = byId("soc-redteam-scope-count");
    if (scopeNode) scopeNode.textContent = Number.isInteger(Number(statusData.redteam_scope_count)) ? String(statusData.redteam_scope_count) : "Not reported";
    const monitor = statusData.endpoint_monitoring || {};
    const monitorStatus = byId("soc-endpoint-monitor-status");
    if (monitorStatus) {
      const health = String(monitor.health_state || (monitor.running === true ? "starting" : monitor.running === false ? "stopped" : "unknown")).toUpperCase();
      const lastSuccess = monitor.last_success_at
        ? new Date(monitor.last_success_at).toLocaleString()
        : "no successful collection yet";
      const age = Number.isFinite(Number(monitor.last_success_age_seconds))
        ? " · last success " + String(monitor.last_success_age_seconds) + "s ago"
        : "";
      const detail = " · " + String(monitor.cycles ?? 0) + " successful cycles · " + String(monitor.failures ?? 0) + " failures";
      const sourceHealth = monitor.last_summary?.source_health;
      const sourceDetail = sourceHealth && typeof sourceHealth === "object"
        ? " · sources " + Object.entries(sourceHealth)
            .map(([name, value]) => name + ":" + String(value?.state || "unknown"))
            .join(" / ")
        : "";
      monitorStatus.textContent = monitor.running === true
        ? health + " · read-only polling" + detail + age + " · " + lastSuccess + sourceDetail
        : (monitor.running === false
          ? health + " · read-only monitoring is inactive" + detail + " · " + lastSuccess + sourceDetail
          : "WAITING FOR BACKEND MONITOR STATUS");
      monitorStatus.dataset.health = health.toLowerCase();
    }
    const monitorStart = byId("soc-endpoint-monitor-start");
    const monitorStop = byId("soc-endpoint-monitor-stop");
    if (monitorStart) monitorStart.disabled = monitor.running === true;
    if (monitorStop) monitorStop.disabled = monitor.running !== true;
  }
  function renderApprovals() {
    const host = byId("soc-approval-list");
    if (!host) return;
    const state = window.SOC?.state || {};
    const approvals = Array.isArray(state.approvals) ? state.approvals : [];
    host.replaceChildren();
    if (state.approvalsLoaded !== true) {
      const loading = document.createElement("p");
      loading.className = "altron-empty";
      loading.textContent = "Waiting for the approval queue from the backend…";
      host.appendChild(loading);
      return;
    }
    if (!approvals.length) {
      const empty = document.createElement("p");
      empty.className = "altron-empty";
      empty.textContent = "No pending operator approvals.";
      host.appendChild(empty);
      return;
    }
    for (const item of approvals) {
      const card = document.createElement("article");
      card.className = "soc-approval-card";
      const title = document.createElement("strong");
      title.textContent = String(item.action || "DEFENSIVE ACTION") + " · " + String(item.target_ip || "target unavailable");
      const detail = document.createElement("p");
      detail.textContent = "Incident " + String(item.incident_id || "unknown") + " · " + String(item.duration_seconds ?? "—") + " seconds · requested by " + String(item.requested_by || "unknown");
      const reason = document.createElement("p");
      reason.textContent = "Reason: " + String(item.reason || "No reason supplied");
      const expiry = document.createElement("small");
      const expiryTime = Number(item.expires_at);
      expiry.textContent = Number.isFinite(expiryTime) ? "Expires: " + new Date(expiryTime * 1000).toLocaleString() : "Expiry not supplied";
      const enabled = window.SOC?.state?.ultronStatus?.enabled === true || window.SOC?.state?.enabled === true;
      const policyNote = document.createElement("small");
      policyNote.className = "soc-approval-policy-note";
      policyNote.textContent = enabled
        ? "This approval will execute the displayed action only after your confirmation."
        : "ULTRON is off. Enable it before approving a response action.";
      const actions = document.createElement("div");
      actions.className = "soc-inline-actions";
      const approve = document.createElement("button");
      approve.type = "button";
      approve.textContent = "Approve & execute";
      approve.dataset.approvalAction = "approve";
      approve.dataset.approvalId = String(item.approval_id || "");
      approve.disabled = !enabled;
      approve.title = enabled ? "Execute this backend-validated action after confirmation." : "Enable ULTRON before approving a response action.";
      const reject = document.createElement("button");
      reject.type = "button";
      reject.textContent = "Reject";
      reject.dataset.approvalAction = "reject";
      reject.dataset.approvalId = String(item.approval_id || "");
      actions.append(approve, reject);
      card.append(title, detail, reason, expiry, policyNote, actions);
      host.appendChild(card);
    }
  }
  function bindApprovalWorkspace() {
    byId("soc-approval-refresh")?.addEventListener("click", () => {
      window.altronSendCommand?.({action:"list_approvals"});
    });
    byId("soc-approval-list")?.addEventListener("click", event => {
      const button = event.target.closest("[data-approval-action]");
      if (!button || !button.dataset.approvalId) return;
      const id = button.dataset.approvalId;
      if (button.dataset.approvalAction === "approve") {
        if (!window.confirm("Approve and execute this backend-validated defensive action for " + button.closest(".soc-approval-card")?.querySelector("strong")?.textContent + "?")) return;
        window.altronSendCommand?.({action:"approve_action",approval_id:id,actor:"operator"});
      } else if (button.dataset.approvalAction === "reject") {
        if (!window.confirm("Reject this pending defensive action request?")) return;
        window.altronSendCommand?.({action:"reject_action",approval_id:id,actor:"operator",reason:"Rejected by operator in ULTRON dashboard"});
      }
    });
  }
  function bindHoneypotWorkspace() {
    const message = byId("soc-honeypot-message");
    const send = command => {
      if (typeof window.altronSendCommand !== "function") {
        if (message) message.textContent = "ULTRON command bridge is not ready.";
        return false;
      }
      return window.altronSendCommand(command);
    };
    byId("soc-honeypot-start")?.addEventListener("click", () => {
      const status = window.SOC?.state?.ultronStatus || {};
      if (status.enabled !== true) {
        if (message) message.textContent = "Enable ULTRON before starting configured honeypot listeners.";
        return;
      }
      if (status.honeypot_active === true) return;
      if (!window.confirm("Start the honeypot on ports configured in the backend policy?")) return;
      if (send({action:"honeypot_start"}) && message) message.textContent = "Start request submitted; waiting for backend status.";
    });
    byId("soc-honeypot-stop")?.addEventListener("click", () => {
      if (window.SOC?.state?.ultronStatus?.honeypot_active !== true) return;
      if (!window.confirm("Stop the configured honeypot listeners?")) return;
      if (send({action:"honeypot_stop"}) && message) message.textContent = "Stop request submitted; waiting for backend status.";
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
        let collapsedGroup = target?.closest("details");
        while (collapsedGroup) {
          collapsedGroup.open = true;
          collapsedGroup = collapsedGroup.parentElement?.closest("details") || null;
        }
        if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });

        if (button.dataset.target === "soc-triage") byId("soc-investigation-id")?.focus();
        if (button.dataset.target === "soc-playbook") byId("cmdInput")?.focus();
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
        root.querySelectorAll("#soc-incident-slot .altron-incident").forEach(card => {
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

  function bindIntelligenceWorkflow() {
    const value = id => byId(id)?.value?.trim() || "";
    const send = command => {
      if (typeof window.altronSendCommand === "function") window.altronSendCommand(command);
      else byId("soc-learning-result").textContent = "ULTRON command bridge is not ready.";
    };
    byId("soc-evidence-attach")?.addEventListener("click", () => send({
      action:"attach_evidence_reference",incident_id:value("soc-evidence-incident"),
      reference_id:value("soc-evidence-id"),kind:value("soc-evidence-kind"),
      source:value("soc-evidence-source"),sha256:value("soc-evidence-sha256"),
      description:value("soc-evidence-description"),actor:value("soc-evidence-actor")}));
    byId("soc-evidence-list")?.addEventListener("click", () => send({
      action:"list_evidence_references",incident_id:value("soc-evidence-incident")}));
    byId("soc-learning-refresh")?.addEventListener("click", () => send({action:"refresh_learning_proposals"}));
    byId("soc-learning-list")?.addEventListener("click", () => send({action:"list_learning_proposals"}));
    byId("soc-learning-approve")?.addEventListener("click", () => send({
      action:"review_learning_proposal",proposal_id:value("soc-learning-id"),decision:"approved",
      reviewer:value("soc-learning-reviewer"),rationale:value("soc-learning-rationale")}));
    byId("soc-learning-reject")?.addEventListener("click", () => send({
      action:"review_learning_proposal",proposal_id:value("soc-learning-id"),decision:"rejected",
      reviewer:value("soc-learning-reviewer"),rationale:value("soc-learning-rationale")}));
    byId("soc-learning-rollback")?.addEventListener("click", () => send({
      action:"rollback_learning_proposal",proposal_id:value("soc-learning-id"),
      reviewer:value("soc-learning-reviewer"),rationale:value("soc-learning-rationale")}));
    byId("soc-learning-evaluate")?.addEventListener("click", () => {
      const samples = Number(value("soc-learning-samples"));
      const precision = Number(value("soc-learning-precision"));
      const recall = Number(value("soc-learning-recall"));
      const f1 = Number(value("soc-learning-f1"));
      if (!value("soc-learning-id") || !value("soc-learning-dataset") ||
          !value("soc-learning-samples") || !value("soc-learning-precision") ||
          !value("soc-learning-recall") || !value("soc-learning-f1") ||
          !Number.isInteger(samples) || samples < 1 || samples > 1000000 ||
          ![precision,recall,f1].every(metric => Number.isFinite(metric) && metric >= 0 && metric <= 1)) {
        const output = byId("soc-learning-result");
        if (output) output.textContent = "Provide a proposal ID, dataset ID, valid sample count and measured precision, recall and F1 values between 0 and 1.";
        return;
      }
      send({action:"evaluate_learning_proposal",proposal_id:value("soc-learning-id"),
        dataset_id:value("soc-learning-dataset"),sample_count:samples,precision,recall,f1,
        evaluator:value("soc-learning-evaluator"),summary:value("soc-learning-summary")});
    });
  }

  function bindInvestigationWorkspace() {
    const value = id => byId(id)?.value?.trim() || "";
    const send = command => {
      const output = byId("soc-investigation-result");
      if (output) output.textContent = "Request submitted to ULTRON…";
      if (typeof window.altronSendCommand === "function") window.altronSendCommand(command);
      else if (output) output.textContent = "ULTRON command bridge is not ready.";
    };
    byId("soc-investigation-run")?.addEventListener("click", () => {
      if (!value("soc-investigation-id")) {
        byId("soc-investigation-result").textContent = "Enter an incident ID first.";
        return;
      }
      send({action:"run_investigation",incident_id:value("soc-investigation-id")});
    });
    byId("soc-investigation-report")?.addEventListener("click", () => {
      if (!value("soc-investigation-id")) {
        byId("soc-investigation-result").textContent = "Enter an incident ID first.";
        return;
      }
      send({action:"investigation_report",incident_id:value("soc-investigation-id"),
        report_type:value("soc-investigation-report-type") || "technical"});
    });
    byId("soc-threat-hunt-run")?.addEventListener("click", () => {
      if (!value("soc-threat-hunt-query")) {
        byId("soc-investigation-result").textContent = "Enter a threat-hunting query first.";
        return;
      }
      send({action:"threat_hunt",query:value("soc-threat-hunt-query"),limit:50});
    });
  }

  function bindDetectionWorkspace() {
    const send = command => window.altronSendCommand(command);
    byId("soc-endpoint-monitor-start")?.addEventListener("click", () => {
      if (window.SOC?.state?.ultronStatus?.enabled !== true) {
        const output = byId("soc-endpoint-monitor-status");
        if (output) output.textContent = "Enable ULTRON before starting endpoint monitoring.";
        return;
      }
      send({action:"start_endpoint_monitoring"});
      const output = byId("soc-endpoint-monitor-status");
      if (output) output.textContent = "Start request submitted; waiting for backend monitor status.";
    });
    byId("soc-endpoint-monitor-stop")?.addEventListener("click", () => {
      send({action:"stop_endpoint_monitoring"});
      const output = byId("soc-endpoint-monitor-status");
      if (output) output.textContent = "Stop request submitted; waiting for backend monitor status.";
    });
    byId("soc-endpoint-monitor-refresh")?.addEventListener("click", () => send({action:"endpoint_monitoring_status"}));
    byId("soc-endpoint-collect")?.addEventListener("click", () => {
      const output = byId("soc-endpoint-result");
      if (output) output.textContent = "Collecting bounded read-only endpoint metadata…";
      send({action:"collect_endpoint_telemetry"});
    });
    byId("soc-integrity-scan")?.addEventListener("click", () => {
      const output = byId("soc-integrity-result");
      const paths = (byId("soc-integrity-paths")?.value || "").split(/\r?\n/).map(item => item.trim()).filter(Boolean);
      if (!paths.length || paths.length > 50 || paths.some(path => path.startsWith("/") || path.split(/[\\/]/).includes(".."))) {
        if (output) output.textContent = "Enter between 1 and 50 relative paths under configured integrity roots.";
        return;
      }
      if (output) output.textContent = "Running the explicitly requested integrity scan…";
      send({action:"scan_endpoint_integrity",paths});
    });
    byId("soc-detection-submit")?.addEventListener("click", () => {
      const output = byId("soc-detection-result");
      let event;
      try {
        event = JSON.parse(byId("soc-detection-event")?.value || "");
      } catch (error) {
        if (output) output.textContent = "Invalid JSON: " + error.message;
        return;
      }
      if (Array.isArray(event)) {
        if (!event.length || event.length > 100) {
          if (output) output.textContent = "Batch must contain between 1 and 100 events.";
          return;
        }
        if (output) output.textContent = "Submitting normalized event batch…";
        send({action:"ingest_detection_batch",events:event});
        return;
      }
      if (!event || typeof event !== "object") {
        if (output) output.textContent = "Event must be a JSON object or an array of events.";
        return;
      }
      if (output) output.textContent = "Submitting normalized event for analysis…";
      send({action:"analyze_detection_event",event});
    });
  }

  function bindDetectionEngineeringWorkspace() {
    const value = id => byId(id)?.value?.trim() || "";
    const output = byId("soc-engineering-result");
    const send = command => {
      if (output) output.textContent = "Submitting request to the local ULTRON backend…";
      if (typeof window.altronSendCommand === "function") window.altronSendCommand(command);
      else if (output) output.textContent = "ULTRON command bridge is not ready.";
    };
    byId("soc-rule-draft")?.addEventListener("click", () => {
      if (!value("soc-rule-request")) {
        if (output) output.textContent = "Describe the detection goal before requesting an AI draft.";
        return;
      }
      send({action:"draft_detection_candidate",request:value("soc-rule-request"),
        format:value("soc-rule-format"),evidence_context:value("soc-rule-context"),actor:"operator"});
    });
    byId("soc-rule-deployment-save")?.addEventListener("click", () => {
      const autoDeployEnabled = !!byId("soc-rule-auto-deploy")?.checked;
      if (autoDeployEnabled && !window.confirm("Automatic deployment skips per-rule reviewer approval for AI-generated rules after native parser validation. Native validation does not prove detection accuracy. Enable only for a controlled rules environment. Continue?")) return;
      send({action:"update_rule_deployment_settings",
        enabled:!!byId("soc-rule-deployment-enabled")?.checked,
        auto_deploy_enabled:autoDeployEnabled,
        root:value("soc-rule-deployment-root"),
        suricata_reload_enabled:!!byId("soc-rule-suricata-reload")?.checked,
        suricata_socket:value("soc-rule-suricata-socket"),
        suricatasc_path:value("soc-rule-suricatasc") || "/usr/bin/suricatasc"});
    });
    byId("soc-rule-approve-deploy")?.addEventListener("click", () => {
      if (!value("soc-rule-id") || !value("soc-rule-rationale")) {
        if (output) output.textContent = "Candidate ID and reviewer rationale are required.";
        return;
      }
      if (!window.confirm("Deploy this exact natively validated rule version to the configured managed directory?")) return;
      send({action:"review_detection_candidate",rule_id:value("soc-rule-id"),decision:"approve_deploy",
        reviewer:value("soc-rule-reviewer") || "operator",rationale:value("soc-rule-rationale")});
    });
    byId("soc-rule-deploy-retry")?.addEventListener("click", () => {
      if (!value("soc-rule-id")) { if (output) output.textContent = "Enter the approved candidate ID."; return; }
      if (!window.confirm("Deploy this previously approved, natively validated candidate version?")) return;
      send({action:"deploy_detection_candidate",rule_id:value("soc-rule-id"),
        actor:value("soc-rule-reviewer") || "operator"});
    });
    byId("soc-rule-deployment-rollback")?.addEventListener("click", () => {
      if (!value("soc-rule-id")) { if (output) output.textContent = "Enter the candidate ID to roll back."; return; }
      if (!window.confirm("Roll back the latest ULTRON-managed deployment for this candidate?")) return;
      send({action:"rollback_detection_deployment",rule_id:value("soc-rule-id"),
        actor:value("soc-rule-reviewer") || "operator"});
    });
    byId("soc-rule-create")?.addEventListener("click", () => {
      if (!value("soc-rule-name") || !value("soc-rule-content")) {
        if (output) output.textContent = "Provide a rule name and candidate rule text.";
        return;
      }
      send({action:"create_detection_candidate",name:value("soc-rule-name"),
        format:value("soc-rule-format"),content:value("soc-rule-content"),actor:"operator"});
    });
    byId("soc-rule-revise")?.addEventListener("click", () => {
      if (!value("soc-rule-id") || !value("soc-rule-content")) {
        if (output) output.textContent = "Candidate ID and revised rule text are required.";
        return;
      }
      send({action:"revise_detection_candidate",rule_id:value("soc-rule-id"),
        content:value("soc-rule-content"),actor:value("soc-rule-reviewer") || "operator"});
    });
    byId("soc-rule-validate")?.addEventListener("click", () => {
      if (!value("soc-rule-id")) { if (output) output.textContent = "Enter a candidate ID."; return; }
      send({action:"validate_detection_candidate",rule_id:value("soc-rule-id"),actor:value("soc-rule-reviewer") || "operator"});
    });
    byId("soc-rule-native-validate")?.addEventListener("click", () => {
      if (!value("soc-rule-id")) { if (output) output.textContent = "Enter a candidate ID."; return; }
      const payload = {action:"validate_detection_candidate_native",rule_id:value("soc-rule-id"),
        actor:value("soc-rule-reviewer") || "operator"};
      if (value("soc-suricata-config")) payload.suricata_config = value("soc-suricata-config");
      send(payload);
    });
    byId("soc-rule-list")?.addEventListener("click", () => send({action:"list_detection_candidates",limit:50}));
    byId("soc-rule-approve")?.addEventListener("click", () => {
      if (!value("soc-rule-id") || !value("soc-rule-rationale")) {
        if (output) output.textContent = "Candidate ID and review rationale are required.";
        return;
      }
      send({action:"review_detection_candidate",rule_id:value("soc-rule-id"),decision:"approve_export",
        reviewer:value("soc-rule-reviewer") || "operator",rationale:value("soc-rule-rationale")});
    });
    byId("soc-rule-reject")?.addEventListener("click", () => {
      if (!value("soc-rule-id") || !value("soc-rule-rationale")) {
        if (output) output.textContent = "Candidate ID and review rationale are required.";
        return;
      }
      send({action:"review_detection_candidate",rule_id:value("soc-rule-id"),decision:"reject",
        reviewer:value("soc-rule-reviewer") || "operator",rationale:value("soc-rule-rationale")});
    });
    byId("soc-rule-rollback")?.addEventListener("click", () => {
      const version = Number(value("soc-rule-version"));
      if (!value("soc-rule-id") || !value("soc-rule-rationale") || !Number.isInteger(version) || version < 1) {
        if (output) output.textContent = "Candidate ID, earlier version and rationale are required.";
        return;
      }
      send({action:"rollback_detection_candidate",rule_id:value("soc-rule-id"),
        target_version:version,reviewer:value("soc-rule-reviewer") || "operator",
        rationale:value("soc-rule-rationale")});
    });
    byId("soc-validation-run")?.addEventListener("click", () => {
      let scenarios;
      try { scenarios = JSON.parse(value("soc-validation-scenarios")); }
      catch (error) { if (output) output.textContent = "Invalid fixture JSON: " + error.message; return; }
      if (!Array.isArray(scenarios) || scenarios.length < 1 || scenarios.length > 100) {
        if (output) output.textContent = "Provide between 1 and 100 labelled fixture scenarios.";
        return;
      }
      send({action:"validate_detection_fixtures",scenarios,
        dataset_label:value("soc-validation-label"),lab_scope:"offline_fixture"});
    });
  }

  function bindCopilotActions(root) {
    root.querySelectorAll("[data-prompt]").forEach(button => {
      button.addEventListener("click", () => {
        const input = byId("cmdInput");
        if (!input) return;
        input.value = button.dataset.prompt;
        input.focus();
      });
    });

    byId("soc-execute-playbook")?.addEventListener("click", () => {
      const input = byId("cmdInput");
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
    const page = byId("page-ai");
    if (!page || byId(ROOT_ID)) return;
    const topRight = document.querySelector(".topbar .top-right");
    const masterToggle = byId("ultronToggle");
    const workspaceSwitch = byId("pageSwitch");
    if (topRight && masterToggle && workspaceSwitch) {
      masterToggle.classList.add("switch", "ultron-power-toggle");
      masterToggle.setAttribute("aria-label", "Enable or disable ULTRON");
      masterToggle.title = "Enable or disable the ULTRON defence control plane";
      if (masterToggle.parentElement !== topRight) topRight.insertBefore(masterToggle, workspaceSwitch);
    }
    window.altronSendCommand = command => {
      if (!command || typeof command !== "object" || typeof command.action !== "string") return false;
      return typeof window.__ultronEnqueueCommand === "function"
        ? window.__ultronEnqueueCommand(command)
        : (window._altron_pending_command = JSON.stringify(command), true);
    };
    window.altronOpenDocs = () => {
      const slot = byId("soc-docs-slot");
      if (slot) { slot.textContent = "SOC operations runbook: docs/SOC_OPERATIONS_PLAYBOOK.md in the repository."; slot.scrollIntoView({behavior:"smooth",block:"start"}); }
    };
    const root = document.createElement("div");
    root.id = ROOT_ID;
    root.innerHTML = createMarkup();
    page.appendChild(root);

    // Reuse the existing automation-mode and task controls in the visible ULTRON workspace.
    const modeSlot = byId("soc-brain-controls");
    if (modeSlot && byId("modes")) {
      const modeLabel = document.createElement("p");
      modeLabel.className = "soc-control-label";
      modeLabel.textContent = "AUTOMATION MODE";
      modeSlot.appendChild(modeLabel);
      moveExistingNode("modes", modeSlot);
    }
    const commandSlot = byId("soc-side-controls");
    if (commandSlot && byId("cmdForm")) {
      const commandLabel = document.createElement("p");
      commandLabel.className = "soc-control-label";
      commandLabel.textContent = "TASK CONSOLE";
      commandSlot.appendChild(commandLabel);
      moveExistingNode("cmdForm", commandSlot);
      moveExistingNode("cmdReply", commandSlot);
    }

    // Keep the existing animated particle-sphere implementation and move its
    // already-initialized canvas into the visible command-centre core.
    const coreCanvas = byId("aiCore");
    const core = byId("soc-command-centre");
    if (coreCanvas && core) {
      coreCanvas.id = "soc-ultron-particle-core";
      coreCanvas.classList.add("soc-core-canvas");
      coreCanvas.setAttribute("aria-label", "Animated ULTRON particle-sphere core");
      const caption = core.querySelector(".soc-core-caption");
      core.insertBefore(coreCanvas, caption || core.firstChild);
    }
    const image = root.querySelector(".soc-core-image");
    const fallback = root.querySelector(".soc-core-fallback");
    if (image) image.hidden = true;
    if (fallback) fallback.hidden = true;

    // Keep advanced operator workflows available without making the landing
    // view a long wall of forms and technical text.
    const commandBody = root.querySelector(".soc-command-body");
    if (commandBody) {
      const advanced = document.createElement("details");
      advanced.className = "soc-advanced";
      const summary = document.createElement("summary");
      summary.textContent = "Advanced security workflows";
      const content = document.createElement("div");
      content.className = "soc-advanced-content";
      advanced.append(summary, content);
      const workflowSections = [
        ["soc-approvals", "Approvals & response safety"],
        ["soc-investigations", "Investigations & case evidence"],
        ["soc-intelligence", "Evidence & learning review"],
        ["soc-detection", "Telemetry & behavioural detection"],
        ["soc-engineering", "Detection engineering"],
        ["soc-honeypot", "Honeypot / deception sensor"],
        ["soc-redteam", "Red-team planning"],
        ["soc-docs-slot", "SOC operations documentation"]
      ];
      workflowSections.forEach(([id, label]) => {
        const section = byId(id);
        if (!section) return;
        const group = document.createElement("details");
        group.className = "soc-workflow-detail";
        const heading = document.createElement("summary");
        heading.textContent = label;
        group.append(heading, section);
        content.appendChild(group);
      });
      commandBody.appendChild(advanced);
    }
    bindNavigation(root);
    bindIncidentFilters(root);
    const incidentHost = byId("soc-incident-slot");
    incidentHost?.addEventListener("click", event => {
      const investigate = event.target.closest("[data-soc-investigate]");
      if (!investigate || !investigate.dataset.socInvestigate) return;
      window.altronSendCommand({action:"run_investigation",incident_id:investigate.dataset.socInvestigate});
      const output = byId("soc-investigation-result");
      if (output) output.textContent = "Submitting a read-only investigation for the selected incident…";
    });
    incidentHost?.addEventListener("submit", event => {
      const form = event.target.closest("[data-soc-block-form]");
      if (!form) return;
      event.preventDefault();
      const incidentId = form.dataset.socBlockForm;
      const reason = form.elements.reason?.value?.trim() || "";
      const duration = Number(form.elements.duration_seconds?.value);
      if (!incidentId || reason.length < 5 || reason.length > 500 ||
          ![300,600,900,1800,3600].includes(duration)) {
        const note = form.querySelector(".soc-block-request-note");
        if (note) note.textContent = "Enter a clear reason and choose a supported duration.";
        return;
      }
      if (window.SOC?.state?.ultronStatus?.enabled !== true && window.SOC?.state?.enabled !== true) {
        const note = form.querySelector(".soc-block-request-note");
        if (note) note.textContent = "ULTRON is disabled. Enable it before requesting approval.";
        return;
      }
      if (!window.confirm("Submit a " + (duration / 60) + "-minute temporary block request for incident " + incidentId + "? This will not block the address unless an operator separately approves it.")) return;
      if (!window.altronSendCommand({action:"request_temp_block",incident_id:incidentId,actor:"operator",duration_seconds:duration,reason})) {
        const note = form.querySelector(".soc-block-request-note");
        if (note) note.textContent = "The command could not be queued. Wait and retry.";
        return;
      }
      const note = form.querySelector(".soc-block-request-note");
      if (note) note.textContent = "Approval request submitted. Waiting for the backend response.";
      const submit = form.querySelector('button[type="submit"]');
      if (submit) submit.disabled = true;
    });
    bindCopilotActions(root);
    bindIntelligenceWorkflow();
    bindInvestigationWorkspace();
    bindDetectionWorkspace();
    bindDetectionEngineeringWorkspace();
    bindHoneypotWorkspace();
    bindApprovalWorkspace();
    const docs = byId("soc-docs-slot");
    if (docs) docs.textContent = "Operational documentation is maintained in docs/SOC_OPERATIONS_PLAYBOOK.md.";
    if (window.SOC?.on) {
      window.SOC.on("ultron", updateStatusReadouts);
      window.SOC.on("tasks", updateStatusReadouts);
      window.SOC.on("approvals", () => { updateStatusReadouts(); renderApprovals(); });
    }
    updateStatusReadouts();
    renderApprovals();
    window._altron_pending_command = JSON.stringify({action:"list_approvals"});
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", assembleCommandCenter, { once: true });
  } else {
    assembleCommandCenter();
  }
})();
window.ingestUltronEvidenceReference = result => {
  const host = document.getElementById("soc-evidence-result");
  if (host) host.textContent = JSON.stringify(result, null, 2);
};
window.ingestUltronEvidenceReferences = result => {
  const host = document.getElementById("soc-evidence-result");
  if (host) host.textContent = JSON.stringify(result, null, 2);
};
window.ingestUltronLearningProposals = result => {
  const host = document.getElementById("soc-learning-result");
  if (host) host.textContent = JSON.stringify(result, null, 2);
};
window.ingestUltronLearningProposalResult = result => {
  const host = document.getElementById("soc-learning-result");
  if (host) host.textContent = JSON.stringify(result, null, 2);
  if (result && result.id) {
    const field = document.getElementById("soc-learning-id");
    if (field) field.value = result.id;
  }
};

window.ingestUltronInvestigationWorkspace = result => {
  const host = document.getElementById("soc-investigation-result");
  if (host) host.textContent = JSON.stringify(result, null, 2);
};

window.ingestUltronDetectionResult = result => {
  const host = document.getElementById("soc-detection-result");
  if (host) host.textContent = JSON.stringify(result, null, 2);
};
window.ingestUltronEndpointTelemetryResult = result => {
  const host = document.getElementById("soc-endpoint-result");
  if (host) host.textContent = JSON.stringify(result, null, 2);
};
window.ingestUltronIntegrityResult = result => {
  const host = document.getElementById("soc-integrity-result");
  if (host) host.textContent = JSON.stringify(result, null, 2);
};
window.ingestUltronEngineeringResult = result => {
  const host = document.getElementById("soc-engineering-result");
  if (host) host.textContent = JSON.stringify(result, null, 2);
  if (result && result.rule_id) {
    const field = document.getElementById("soc-rule-id");
    if (field) field.value = result.rule_id;
  }
  if (result && typeof result.name === "string") {
    const field = document.getElementById("soc-rule-name");
    if (field) field.value = result.name;
  }
  if (result && typeof result.content === "string") {
    const field = document.getElementById("soc-rule-content");
    if (field) field.value = result.content;
  }
  if (result && typeof result.format === "string") {
    const field = document.getElementById("soc-rule-format");
    if (field) field.value = result.format;
  }
};
