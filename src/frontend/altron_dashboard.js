/* ULTRON global mode controller; mode changes follow backend acknowledgement. */
(() => {
 "use strict";
 if(window.__altronDashboardInstalled)return;
 window.__altronDashboardInstalled=true;
 const $=id=>document.getElementById(id);
 let enabled=false, pending=false, lastSimpleTab="overview";
 const tabs=["overview","alerts","blocked","flow","threat","corr"];
 function send(command){window._altron_pending_command=JSON.stringify(command);}
 window.altronSendCommand=send;
 function setMode(on){
  enabled=!!on;
  document.documentElement.classList.toggle("altron-active",enabled);
  document.body.classList.toggle("altron-active",enabled);
  document.body.classList.toggle("altron-mode",enabled);
  const btn=$("altron-master-toggle");
  if(btn){btn.setAttribute("aria-pressed",enabled?"true":"false");btn.textContent=enabled?"ULTRON · ON":"ULTRON · OFF";btn.classList.toggle("is-on",enabled);btn.disabled=false;}
  tabs.forEach(tab=>{const el=$("tab-"+tab);if(el)el.style.display=enabled?"none":(tab===lastSimpleTab?"block":"none");});
  const docs=$("tab-docs");if(docs)docs.style.display="none";
  const altron=$("tab-altron");if(altron)altron.style.display=enabled?"block":"none";
  const state=$("altron-master-state");if(state)state.textContent=enabled?"AUTONOMOUS DEFENCE LAYER ENABLED":"DEFENCE LAYER STANDBY";
  const protection=$("altron-protection-state");if(protection)protection.textContent=enabled?"ULTRON ACTIVE":"ULTRON OFF";
 }
 function renderStatus(data){
  if(!data||typeof data!=="object")return;
  window.__ultronStatusData = data;
  if(typeof data.enabled==="boolean"){pending=false;setMode(data.enabled);}
  const fields={"altron-brain-state":data.brain||"unknown","altron-brain-state-copy":data.brain||"unknown","altron-automation-level":data.automation_level||"assisted","altron-open-incidents":data.open_incidents??0,"altron-total-incidents":data.incidents_seen??0,"altron-honeypot-state":data.honeypot_active?"ACTIVE":"STOPPED","altron-honeypot-ports":(data.honeypot_ports||[]).join(", ")||"None","altron-open-incidents-metric":data.open_incidents??0,"altron-total-incidents-metric":data.incidents_seen??0,"altron-automation-level-metric":String(data.automation_level||"assisted").toUpperCase(),"altron-honeypot-state-metric":data.honeypot_active?"ACTIVE":"STOPPED"};
  Object.entries(fields).forEach(([id,value])=>{if($(id))$(id).textContent=String(value);});
  const caps=$("altron-capabilities");if(caps&&Array.isArray(data.capabilities))caps.innerHTML=data.capabilities.map(x=>"<li>"+escapeHtml(x)+"</li>").join("");
  const limits=$("altron-limitations");if(limits&&Array.isArray(data.limitations))limits.innerHTML=data.limitations.map(x=>"<li>"+escapeHtml(x)+"</li>").join("");
  const honey=$("altron-honeypot-toggle");if(honey){honey.dataset.active=data.honeypot_active?"true":"false";honey.textContent=data.honeypot_active?"STOP HONEY PORTS":"START HONEY PORTS";}
 }
 function escapeHtml(value){return String(value).replace(/[&<>"']/g,ch=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch]));}
 function addIncident(item){
  const list=$("altron-incident-list");if(!list||!item)return;
  const empty=list.querySelector(".altron-empty");if(empty)empty.remove();
  const row=document.createElement("article");row.className="altron-incident";
  row.innerHTML="<div><b>"+escapeHtml(item.severity||"INFO")+" · "+escapeHtml(item.category||"Detection")+"</b><small>"+escapeHtml(item.source_ip||"unknown")+" · "+escapeHtml(item.timestamp||"")+"</small><p>"+escapeHtml(item.signature||"Incident received")+"</p></div><span>"+escapeHtml(item.status||"OPEN")+"</span>";
  list.prepend(row);while(list.children.length>30)list.lastElementChild.remove();
 }
 window.ingestAltronStatus=renderStatus;
 window.ingestAltronIncident=addIncident;
 window.ingestAltronInvestigation=result=>{const host=$("altron-investigation-result");if(host&&result)host.textContent="INCIDENT "+result.incident_id+" · "+(result.response_plan?result.response_plan.action:"REVIEW")+" · "+(result.observed_facts||[]).join(" | ")+" · Evidence gaps: "+(result.evidence_gaps||[]).join("; ");};
 window.altronSetEnabled=on=>{if(pending)return;pending=true;const btn=$("altron-master-toggle");if(btn){btn.disabled=true;btn.textContent="ULTRON · WAIT";}send({action:"set_enabled",enabled:!!on});};
 window.altronSetAutomation=level=>send({action:"set_automation",level:String(level)});
 window.altronHoneypot=on=>send({action:on?"honeypot_start":"honeypot_stop"});
 window.altronInvestigateLatest=()=>send({action:"investigate_latest"});
 window.ingestAltronTaskResult=result=>{const host=$("altron-task-result");if(host)host.textContent=JSON.stringify(result,null,2);};
 window.altronAttachEvidenceReference=payload=>send({action:"attach_evidence_reference",...payload});
 window.altronListEvidenceReferences=incidentId=>send({action:"list_evidence_references",incident_id:String(incidentId||"")});
 window.altronRefreshLearningProposals=()=>send({action:"refresh_learning_proposals"});
 window.altronListLearningProposals=()=>send({action:"list_learning_proposals"});
 window.altronSubmitTask=()=>{const field=$("altron-task-input");if(!field||!field.value.trim())return;const host=$("altron-task-result");if(host)host.textContent="ULTRON is processing the request using the configured AI provider and validated tools…";send({action:"task",request:field.value.trim()});};
 window.altronOpenDocs=()=>{if(!enabled)return;const docs=$("tab-docs"),altron=$("tab-altron");if(docs&&altron){altron.style.display="none";docs.style.display="block";}};
 const originalShowTab=window.showTab;
 if(typeof originalShowTab==="function")window.showTab=function(tab){if(enabled){const docs=$("tab-docs"),altron=$("tab-altron");if(docs)docs.style.display="none";if(altron)altron.style.display="block";return;}if(tabs.includes(tab))lastSimpleTab=tab;originalShowTab(tab);};
 document.addEventListener("DOMContentLoaded",()=>{
  const toggle=$("altron-master-toggle");if(toggle)toggle.addEventListener("click",()=>window.altronSetEnabled(!enabled));
  const automation=$("altron-automation-select");if(automation)automation.addEventListener("change",()=>window.altronSetAutomation(automation.value));
  const honey=$("altron-honeypot-toggle");if(honey)honey.addEventListener("click",()=>window.altronHoneypot(honey.dataset.active!=="true"));
  const investigate=$("altron-investigate-btn");if(investigate)investigate.addEventListener("click",window.altronInvestigateLatest);
  const task=$("altron-task-submit");if(task)task.addEventListener("click",window.altronSubmitTask);
  setMode(false);
 });
})();