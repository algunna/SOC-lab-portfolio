"use strict";
const $ = id => document.getElementById(id);
const make = (tag, text, cls) => {
  const el = document.createElement(tag);
  if (text !== undefined) el.textContent = String(text);
  if (cls) el.className = cls;
  return el;
};
const clear = el => el.replaceChildren();
const show = (el, value) => { el.hidden = !value; };
const time = n => n == null ? "—" : Number(n).toFixed(2) + " s";
const pretty = value => String(value).replaceAll("_", " ");
let state = {status:"idle"}, csrf = null, selected = null, seenVersion = null, seenRun = null, mutationEpoch = 0, busy = false, polling = false, online = false;
let outcomeUnknown = false;
let rendered = null, queueSignature = null, feedSignature = null, scoreSignature = null, coverageSignature = null;
const message = text => { $("message").textContent = text; };
function table(headers, rows) {
  const wrap = make("div", undefined, "table-wrap"), t = make("table"), head = make("thead"), tr = make("tr");
  headers.forEach(x => tr.append(make("th", x))); head.append(tr); t.append(head);
  const body = make("tbody");
  for (const row of rows) {
    const r = make("tr");
    for (const [i,value] of row.entries()) {
      const cell=make("td"), label=make("span",headers[i],"mobile-label");
      label.setAttribute("aria-hidden","true");
      cell.append(label,value instanceof Node ? value : make("span",value));
      r.append(cell);
    }
    body.append(r);
  }
  t.append(body); wrap.append(t); return wrap;
}
function current() { return (state.cases || []).find(c => c.key === selected); }
function setOnline(value) {
  online = value; $("connection-dot").classList.toggle("online", value);
  $("connection").textContent = value ? "Local console connected" : "Connection unavailable";
}
function controls() {
  const running = state.status === "running";
  $("start").disabled = !online || busy || running;
  $("start").textContent = state.id ? "New shift" : "Start shift";
  $("stop").disabled = !online || busy || !running;
  $("scenario").disabled = running || busy; $("speed").disabled = running || busy;
  show($("export"), Boolean(state.id));
  if(state.id) $("export").href = "/api/export?run_id=" + encodeURIComponent(state.id);
  const c = current();
  $("save").disabled = !online || busy || !c || state.status === "failed" || c.version !== seenVersion || state.id !== seenRun;
  $("action").disabled = busy || !online;
  $("rationale").disabled = busy || !online;
  document.querySelectorAll(".queue-button").forEach(button=>{button.disabled=busy;});
}
function selectCase(k) {
  if (busy || selected === k) return;
  if (selected !== k && $("rationale").value && !window.confirm("Discard the unsubmitted rationale?")) return;
  selected = k;
  seenRun = state.id;
  seenVersion = current()?.version ?? null;
  $("rationale").value = ""; $("action").value = "note";
  rendered = null;
  render();
}
function renderQueue() {
  const queue = $("queue"), cases = state.cases || [];
  const signature = JSON.stringify([state.id,selected,cases.map(c=>[c.key,c.version])]);
  if(signature===queueSignature)return; queueSignature=signature;
  const focusedKey = document.activeElement?.dataset?.caseKey;
  clear(queue); $("queue-count").textContent = cases.length + " leads";
  if (!cases.length) { queue.append(make("p", "No leads received yet.", "empty")); return; }
  for (const c of [...cases].reverse()) {
    const b = make("button", undefined, "queue-button" + (selected === c.key ? " selected" : ""));
    b.type = "button"; b.dataset.caseKey = c.key;
    b.setAttribute("aria-pressed", String(selected === c.key));
    b.append(make("span", c.active ? c.severity : "Withdrawn", "tag " + (c.active ? c.severity : "withdrawn")),
      make("strong", c.finding.title), make("small", c.finding.rule + " · " + c.finding.anchor),
      make("small", pretty(c.status) + " · v" + c.version));
    b.addEventListener("click", () => selectCase(c.key)); queue.append(b);
    if (focusedKey === c.key) b.focus({preventScroll:true});
  }
}
function renderFinding() {
  const c = current(), box = $("finding"), history = $("history");
  if (!c) {
    box.classList.add("empty"); clear(box); box.append(make("p","Select an alert to review its evidence, scope and alternative explanations.","empty"));
    clear(history); show($("review"), false); $("finding-tag").textContent = ""; rendered = null; return;
  }
  box.classList.remove("empty");
  const signature = state.id + ":" + c.key + ":" + c.version;
  if (rendered !== signature) {
    rendered = signature; clear(box); clear(history);
    const f = c.finding;
    $("finding-tag").textContent = f.rule + " · v" + c.version;
    box.append(make("h3",f.title,"finding-title"),
      make("p", (c.active ? "Unverified lead" : "Withdrawn — pending human reassessment") + " · Zone " + f.zone + " · " + (f.subject || "No identity attributed"), "muted"),
      make("p", f.explanation));
    if (c.withdrawal) {
      box.append(make("p","Reassessment: " + c.withdrawal.reason + ". The previous finding is retained; withdrawal does not prove benign activity."));
      if(c.withdrawal.evidence_ids) box.append(make("p","Related records: " + c.withdrawal.evidence_ids.join(", "),"muted"));
    }
    const context = make("div",undefined,"context");
    for (const [heading, description] of [
      ["Alternative explanations", f.alternatives],["Suggested analyst action", f.suggested_next_step],
      ["Replay timing", "Detected " + time(c.first_detected) + " after start · " + time(c.detection_seconds) + " after anchor arrival · first review delay " + time(c.first_review)]]) {
      const block = make("div"); block.append(make("h3",heading),make("p",description)); context.append(block);
    }
    box.append(context,make("h3",c.active ? "Evidence timeline (source UTC)" : "Historical evidence timeline (source UTC)"));
    box.append(table(["UTC","Asset","Subject","Event","Record / digest"], f.evidence.map(({record,sha256}) => {
      const details = make("details"); details.append(make("summary",record.id),make("code",sha256));
      return [record.ts,record.asset,record.subject||"—",pretty(record.kind),details];
    })));
    // Related arrival records are visible independently of the rule's selected evidence.
    const related = state.arrivals.filter(a => (f.evidence.some(e => e.record.id === a.record.id) || c.withdrawal?.evidence_ids?.includes(a.record.id)));
    box.append(make("p","Arrival order: " + related.map(a => a.record.id + " (" + time(a.elapsed) + ")").join(" · "),"muted"));
    history.append(make("h3","Review and evidence history"));
    for (const item of [...c.history].reverse()) {
      const row = make("div",undefined,"history-row");
      row.append(make("strong",pretty(item.event)), make("small",time(item.elapsed) + (item.value ? " · " + pretty(item.value) : "")));
      if(item.rationale) row.append(make("p",item.rationale));
      if(item.prior_status) row.append(make("p","Previous disposition: " + pretty(item.prior_status)));
      if(item.prior_finding) row.append(make("small","Previous evidence digest ID: " + item.prior_finding.id));
      history.append(row);
    }
  }
  show($("review"),true);
  const changed = c.version !== seenVersion || state.id !== seenRun;
  $("review-version").textContent = changed
    ? "Evidence or review changed. Acknowledge the current version before submitting."
    : "Reviewing version " + c.version + " · " + pretty(c.status);
  let ack = $("ack");
  if (changed && !ack) {
    ack = make("button","Acknowledge current version","secondary"); ack.id = "ack"; ack.type = "button";
    ack.addEventListener("click",()=>{
      if(busy || !online)return;
      if($("rationale").value && !window.confirm("Evidence changed. Discard the old draft and review the current evidence?")) return;
      $("rationale").value = ""; $("action").value="note";
      seenRun=state.id; seenVersion = current()?.version ?? null; render();
    });
    $("review-version").after(ack);
  } else if (!changed && ack) ack.remove();
  // Prevent a stale user's option from suggesting an unsupported escalation.
  $("action").querySelector('option[value="status:escalated"]').disabled = !c.active || c.status !== "investigating";
}
function renderFeed() {
  const feed = $("feed"), arrivals = state.arrivals || [];
  const signature = JSON.stringify([state.id,arrivals.length]);
  if(signature===feedSignature)return;feedSignature=signature;clear(feed);
  if(!arrivals.length) {feed.append(make("p","Waiting for synthetic events.","empty"));return;}
  [...arrivals].reverse().forEach(({record,elapsed}) => {
    const event = make("div",undefined,"event " + record.source);
    event.append(make("small",time(elapsed) + " · " + record.source),make("strong",pretty(record.kind)),
      make("small",record.asset + (record.subject ? " · " + record.subject : "")),make("small",record.ts),make("small",record.id));
    feed.append(event);
  });
}
function renderScore() {
  const s = $("score"); const signature=JSON.stringify([state.id,state.score]);
  if(signature===scoreSignature)return;scoreSignature=signature;
  const wasOpen=s.querySelector("details")?.open;clear(s);
  if(!state.score) {s.append(make("p","Detection results and scenario labels are revealed after the full replay. A stopped shift has no final score.","muted"));return;}
  const result = state.score;
  s.append(make("p","Hand-authored synthetic labels · " + result.evaluated + " evaluated rule/anchor pairs. These are not production performance estimates.","muted"));
  s.append(table(["Evaluation","TP","FP","TN","FN"], [["Ever emitted",...["tp","fp","tn","fn"].map(k=>result.ever_emitted[k])],
    ["Final active",...["tp","fp","tn","fn"].map(k=>result.final_active[k])]]));
  const details = make("details"); details.append(make("summary","Scenario ground truth and analyst dispositions"));
  details.append(table(["Rule / anchor","Scenario label","Review status","Scenario context"],result.labels.map(l=>{
    const k=l.rule+":"+l.anchor, d=result.analyst_dispositions.find(x=>x.key===k);
    return [k,l.positive?"Merits review":"Benign control",d?pretty(d.status):"No lead",l.rationale];
  }))); details.open=Boolean(wasOpen);s.append(details);
}
function render() {
  if(selected && !current()) {selected=null;seenVersion=null;seenRun=null;rendered=null;$("rationale").value="";}
  const received=(state.arrivals||[]).length;
  $("shift-status").textContent = state.id ? pretty(state.status)+" · "+state.scenario+" · "+time(state.elapsed)+" elapsed · "+state.speed+"×" : "Choose a scenario and start a fictional event stream.";
  $("received").textContent=received+" / "+(state.total||0); $("active").textContent=state.active_count||0;
  $("withdrawn").textContent=state.withdrawn_count||0; $("escalated").textContent=state.escalated_count||0;
  $("progress").max=state.total||1; $("progress").value=received;
  const coverage=$("coverage"), notes=state.coverage_notes||[];
  const signature=JSON.stringify([state.id,notes]);
  if(signature!==coverageSignature){
    coverageSignature=signature;coverage.replaceChildren();
    if(!notes.length)coverage.append(make("p","No specific coverage notes yet; this does not establish safety.","muted"));
    else for(const note of notes) coverage.append(make("p",note.rule+" · "+note.anchor+": "+note.reason+" · "+note.evidence_ids.join(", "),"muted"));
  }
  renderQueue(); renderFinding(); renderFeed(); renderScore(); controls();
}
function acceptState(next) {
  const replaced = (state.id || null) !== (next.id || null);
  if(replaced) {
    const hadDraft = selected !== null || Boolean($("rationale").value);
    selected=null; seenVersion=null; seenRun=null; rendered=null;
    $("rationale").value=""; $("action").value="note";
    if(hadDraft)message("Shift changed. Previous selection and draft were discarded; select evidence in the current shift.");
  }
  state=next;
  return replaced;
}
async function request(path, options) {
  const controller=new AbortController();
  const timeout=setTimeout(()=>controller.abort(),6000);
  try { const response=await fetch(path,{...options,signal:controller.signal}); return {ok:response.ok,result:await response.json()}; }
  finally { clearTimeout(timeout); }
}
async function poll() {
  if(busy||polling)return; polling=true;
  const epoch=mutationEpoch;
  try {
    const response=await request("/api/state",{cache:"no-store"});
    if(!response.ok)throw Error("Local console unavailable");
    const result=response.result;
    // An in-flight GET from before a write must not roll the UI back.
    if(!busy && epoch===mutationEpoch){
      const reconnected=!online;const replaced=acceptState(result.state);
      csrf=result.csrf;setOnline(true);if(reconnected&&!replaced)message(outcomeUnknown?"Connection restored. Prior action outcome unknown; inspect review history before retrying.":"");render();
    }
  }catch(e){
    if(!busy && epoch===mutationEpoch){setOnline(false);controls();message("Connection interrupted. Reviews disabled until reconnect.");}
  }
  finally{polling=false;}
}
async function post(path,body,onSuccess) {
  if(busy||!online||!csrf)return;
  mutationEpoch++;busy=true;outcomeUnknown=false;controls();message("");
  try{
    const response=await request(path,{method:"POST",headers:{"Content-Type":"application/json","X-GSOC-Token":csrf},body:JSON.stringify(body)});
    const result=response.result;
    if(!response.ok)throw Error(result.error||"Request refused");
    acceptState(result.state); if(onSuccess)onSuccess(); rendered=null; render(); message("Training action recorded.");
  }catch(e){
    // A transport error leaves the outcome unknown. Never replay a review automatically.
    if(e.name==="AbortError" || e instanceof TypeError || e instanceof SyntaxError){outcomeUnknown=true;setOnline(false);message("Action outcome unknown. Refresh and inspect history before retrying.");}
    else message(e.message);
  }
  finally{busy=false;controls();await poll();}
}
$("start").addEventListener("click",()=>{
  if(state.id&&!window.confirm("Replace the current shift and discard its in-memory state? Export first if needed."))return;
  post("/api/start",{scenario:$("scenario").value,speed:Number($("speed").value),previous:state.id||null},()=>{
    selected=null;seenVersion=null;seenRun=null;$("rationale").value="";
  });
});
$("stop").addEventListener("click",()=>post("/api/stop",{run_id:state.id}));
$("review").addEventListener("submit",e=>{
  e.preventDefault();const c=current();if(!c||c.version!==seenVersion||state.id!==seenRun)return;
  const [action,value=""]=$("action").value.split(":");
  if(action==="status"&&value==="escalated"&&!window.confirm("Record a simulated escalation? No external action will occur."))return;
  post("/api/review",{run_id:seenRun,case_key:c.key,version:seenVersion,action,value,rationale:$("rationale").value},()=>{
    seenRun=state.id;seenVersion=current()?.version??null;$("rationale").value="";$("action").value="note";
  });
});
poll();setInterval(poll,700);
