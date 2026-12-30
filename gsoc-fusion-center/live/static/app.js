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
let state = {status:"idle"}, csrf = null, selected = null, seenVersion = null, busy = false, polling = false, online = false;
let rendered = null, queueSignature = null, feedSignature = null, scoreSignature = null;
const message = text => { $("message").textContent = text; };
function table(headers, rows) {
  const wrap = make("div", undefined, "table-wrap"), t = make("table"), head = make("thead"), tr = make("tr");
  headers.forEach(x => tr.append(make("th", x))); head.append(tr); t.append(head);
  const body = make("tbody");
  for (const row of rows) {
    const r = make("tr");
    for (const value of row) { const cell = make("td"); cell.append(value instanceof Node ? value : document.createTextNode(String(value))); r.append(cell); }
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
  const c = current();
  $("save").disabled = !online || busy || !c || state.status === "failed" || c.version !== seenVersion;
}
function selectCase(k) {
  if (selected !== k && $("rationale").value && !window.confirm("Discard the unsubmitted rationale?")) return;
  selected = k;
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
    clear(box); box.append(make("p","Select an alert to review its evidence, scope and alternative explanations.","empty"));
    clear(history); show($("review"), false); $("finding-tag").textContent = ""; rendered = null; return;
  }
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
    box.append(table(["UTC","Source","Event","Record / digest"], f.evidence.map(({record,sha256}) => {
      const details = make("details"); details.append(make("summary",record.id),make("code",sha256));
      return [record.ts,record.source,pretty(record.kind),details];
    })));
    // Related arrival records are visible independently of the rule's selected evidence.
    const related = state.arrivals.filter(a => f.evidence.some(e => e.record.id === a.record.id));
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
  const changed = c.version !== seenVersion;
  $("review-version").textContent = changed
    ? "Evidence or review changed. Acknowledge the current version before submitting."
    : "Reviewing version " + c.version + " · " + pretty(c.status);
  let ack = $("ack");
  if (changed && !ack) {
    ack = make("button","Acknowledge current version","secondary"); ack.id = "ack"; ack.type = "button";
    ack.addEventListener("click",()=>{ seenVersion = current()?.version ?? null; render(); });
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
  if(selected && !current()) {selected=null;seenVersion=null;rendered=null;$("rationale").value="";}
  const received=(state.arrivals||[]).length;
  $("shift-status").textContent = state.id ? pretty(state.status)+" · "+state.scenario+" · "+time(state.elapsed)+" elapsed · "+state.speed+"×" : "Choose a scenario and start a fictional event stream.";
  $("received").textContent=received+" / "+(state.total||0); $("active").textContent=state.active_count||0;
  $("withdrawn").textContent=state.withdrawn_count||0; $("escalated").textContent=state.escalated_count||0;
  $("progress").max=state.total||1; $("progress").value=received;
  renderQueue(); renderFinding(); renderFeed(); renderScore(); controls();
}
async function poll() {
  if(busy||polling)return; polling=true;
  try {
    const response=await fetch("/api/state",{cache:"no-store"});
    if(!response.ok)throw Error("Local console unavailable");
    const result=await response.json();
    if(!busy){const reconnected=!online;state=result.state;csrf=result.csrf;setOnline(true);if(reconnected)message("");render();}
  }catch(e){setOnline(false);controls();message("Connection interrupted. Reviews disabled until reconnect.");}
  finally{polling=false;}
}
async function post(path,body,onSuccess) {
  if(busy||!online||!csrf)return;
  busy=true; controls(); message("");
  try{
    const response=await fetch(path,{method:"POST",headers:{"Content-Type":"application/json","X-GSOC-Token":csrf},body:JSON.stringify(body)});
    const result=await response.json();
    if(!response.ok)throw Error(result.error||"Request refused");
    state=result.state; if(onSuccess)onSuccess(); rendered=null; render(); message("Training action recorded.");
  }catch(e){message(e.message);}
  finally{busy=false;controls();await poll();}
}
$("start").addEventListener("click",()=>{
  if(state.id&&!window.confirm("Replace the current shift and discard its in-memory state? Export first if needed."))return;
  post("/api/start",{scenario:$("scenario").value,speed:Number($("speed").value),previous:state.id||null},()=>{
    selected=null;seenVersion=null;$("rationale").value="";
  });
});
$("stop").addEventListener("click",()=>post("/api/stop",{run_id:state.id}));
$("review").addEventListener("submit",e=>{
  e.preventDefault();const c=current();if(!c||c.version!==seenVersion)return;
  const [action,value=""]=$("action").value.split(":");
  if(action==="status"&&value==="escalated"&&!window.confirm("Record a simulated escalation? No external action will occur."))return;
  post("/api/review",{run_id:state.id,case_key:c.key,version:seenVersion,action,value,rationale:$("rationale").value},()=>{
    seenVersion=current()?.version??null;$("rationale").value="";$("action").value="note";
  });
});
poll();setInterval(poll,700);
