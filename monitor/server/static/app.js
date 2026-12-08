'use strict';
const $ = id => document.getElementById(id);
let authenticated = false, busy = false;
let historyMode = false;
let pages = {events:[],alerts:[],windows:[],incidents:[]}, cursors = {};
const count = n => Number(n || 0).toLocaleString();
const time = value => value ? new Date(typeof value === 'number' ? value * 1000 : value).toLocaleTimeString() : 'Never';
const date = value => new Date(typeof value === 'number' ? value * 1000 : value).toLocaleString();
function el(tag, text, cls) { const n = document.createElement(tag); if(text !== undefined) n.textContent = text; if(cls) n.className = cls; return n; }
function badge(value) { return el('span',value.replaceAll('_',' '),'badge '+value); }
function setPasswordVisibility(visible){
  $('password').type=visible?'text':'password';
  const button=$('toggle-password');button.title=visible?'Hide password':'Show password';
  button.setAttribute('aria-label',visible?'Hide password':'Show password');
  button.setAttribute('aria-pressed',String(visible));
}
function showLogin(message='') { authenticated=false; setPasswordVisibility(false); $('console').hidden=true; $('login-screen').hidden=false; $('login-error').textContent=message; }
async function api(path, options={}) {
  const response=await fetch(path,{...options,credentials:'same-origin',headers:{'Content-Type':'application/json',...(options.headers||{})}});
  // A signed-out startup probe and an incorrect password are normal login
  // states. Only an authenticated API request can indicate session expiry.
  if(response.status===401 && authenticated && path!=='/auth/login')showLogin('Your session has expired. Please sign in again.');
  if(!response.ok){ const body=await response.json().catch(()=>({})); throw new Error(typeof body.detail==='string'?body.detail:'Request failed ('+response.status+')'); }
  return response.json();
}
function params(cursor) { const p=new URLSearchParams({limit:'30'}); if($('endpoint').value)p.set('endpoint_id',$('endpoint').value); if(cursor)p.set('cursor',cursor); return p; }
function empty(container,text){ container.replaceChildren(el('div',text,'empty')); }
function renderFleet(all){
  const select=$('endpoint'), chosen=select.value;
  const options=[el('option','All endpoints')]; options[0].value='';
  for(const endpoint of all){const option=el('option',endpoint.id);option.value=endpoint.id;options.push(option);}
  select.replaceChildren(...options); select.value=chosen;
  const items=chosen?all.filter(e=>e.id===chosen):all;
  $('online-count').textContent=count(items.filter(e=>e.status==='online').length);
  $('endpoint-count').textContent=items.length+' provisioned endpoint'+(items.length===1?'':'s');
  $('event-count').textContent=count(items.reduce((n,e)=>n+e.event_count,0));
  $('alert-count').textContent=count(items.reduce((n,e)=>n+e.incident_count,0));
  $('excluded-count').textContent=count(items.reduce((n,e)=>n+e.excluded_count,0));
  const cards=$('endpoint-cards');cards.replaceChildren();
  if(!items.length)empty(cards,'No endpoints yet. Provision an agent and connect it to this server.');
  for(const endpoint of items){
    const card=el('article',undefined,'endpoint-card'), text=el('div');
    text.append(el('div',endpoint.id,'endpoint-name'));
    const health=endpoint.health;
    text.append(el('div',health?`${health.hostname} · Agent ${health.agent_version}\nLast heartbeat ${time(endpoint.heartbeat)} · Queue ${count(health.queue_depth)}\nDrops ${count(health.dropped_events)} · Collection errors (total) ${count(health.collection_errors)}\nUnresolved samples ${count(health.active_sampling_errors)} · Recovered ${count(health.recovered_samples)}\nLatest ingestion lag ${endpoint.lag_seconds===null?'—':endpoint.lag_seconds+'s'} · ${health.delivery_status}`:'Provisioned · Waiting for first heartbeat','endpoint-meta'));
    if(health)text.append(el('div',`Baseline coverage: ${(health.baseline_status||'unknown').replaceAll('_',' ')} · ${count(health.baseline_files)} files\nStartup scanned ${count(health.baseline_scanned)} · Reused ${count(health.baseline_reused)} · Scan errors ${count(health.baseline_scan_errors)}`,'endpoint-meta'));
    card.append(text,badge(endpoint.status));cards.append(card);
  }
  const troubled=items.filter(e=>e.health?.degraded||e.status==='stale'||e.status==='offline');
  $('notice').hidden=!troubled.length;
  $('notice').textContent=troubled.length?'Collection needs attention on '+troubled.map(e=>e.id).join(', ')+'. Review endpoint health; telemetry may be incomplete.':'';
}
function renderEvents(){
  const body=$('event-rows');body.replaceChildren();
  for(const event of pages.events){
    const tr=el('tr');tr.append(el('td',date(event.observed_at)),el('td',event.endpoint_id));
    const operation=el('td');operation.append(badge(event.kind));tr.append(operation);
    tr.append(el('td',(event.path||'[outside scope]')+(event.dest_path?' → '+event.dest_path:event.boundary_move?' → [outside scope]':''),'path'));
    tr.append(el('td',event.entropy===null?'—':event.entropy.toFixed(2)));
    const eligibility=el('td');eligibility.append(badge(event.eligibility));tr.append(eligibility);body.append(tr);
  }
  if(!pages.events.length){const row=el('tr'),cell=el('td','No file events for this scope. Start the agent to begin monitoring.','empty');cell.colSpan=6;row.append(cell);body.append(row);}
}
function renderAlerts(){
  const list=$('alert-list');
  const opened=new Set([...list.querySelectorAll('details[open]')].map(n=>n.dataset.id));list.replaceChildren();
  for(const alert of pages.alerts){
    const details=el('details');details.dataset.id=alert.seq;details.open=opened.has(String(alert.seq));
    const summary=el('summary');summary.append(badge(alert.severity),el('strong',alert.endpoint_id),el('span',date(alert.window_start)),el('span',alert.score+' / 100','score'));
    const evidence=el('div',undefined,'evidence');evidence.append(el('p',`Matched signals from ${date(alert.window_start)} to ${date(alert.window_end)} (10-second evidence):`));
    const ul=el('ul');for(const rule of alert.rules){let text=`${rule.signal.replaceAll('_',' ')}: ${Number(rule.observed).toFixed(2)} ≥ ${rule.threshold} · +${rule.points} points`;if(rule.entropy_increase_files!==undefined)text+=` · entropy rise ≥ ${rule.entropy_threshold} on ${rule.entropy_increase_files} distinct files (minimum ${rule.minimum_samples})`;ul.append(el('li',text));}
    evidence.append(ul,el('small',`Rule score ${alert.rule_score??alert.score} · Rule configuration ${alert.config_version} · Incident #${alert.incident_id??'legacy'} · Alert recorded ${date(alert.created_at)}`));
    appendModels(evidence,alert.hybrid);
    evidence.append(el('small','Experimental behavioral detection. Model scores and SHAP contributions do not establish malware or causation.'));
    details.append(summary,evidence);list.append(details);
  }
  if(!pages.alerts.length)empty(list,'No elevated or high detections in this scope. This does not establish that an endpoint is safe.');
}
function modelName(name){return ({xgboost:'XGBoost',random_forest:'Random Forest',autoencoder:'Autoencoder',colpr_inspired:'CoLPR-inspired'})[name]||name.replaceAll('_',' ');}
function appendModels(parent,hybrid){
  if(!hybrid||hybrid.status!=='ready'){parent.append(el('p','ML status: '+(hybrid?.status||'not evaluated')+(hybrid?.error?' · '+hybrid.error:'')));return;}
  parent.append(el('p',`Hybrid evidence: ${(hybrid.reasons||[]).join(', ').replaceAll('_',' ')||'No model agreement'} · ${(hybrid.inference_ms||0).toFixed(2)} ms · Bundle ${hybrid.version}`));
  if(hybrid.window_start!==undefined)parent.append(el('small',`ML bucket ${date(hybrid.window_start)} to ${date(hybrid.window_end)}. Rolling rule evidence can use a different interval.`));
  for(const [name,model] of Object.entries(hybrid.models)){
    const box=el('section',undefined,'model-evidence');
    box.append(el('strong',modelName(name)),document.createTextNode(` · ${model.flagged?'Flagged':'Below threshold'} · ${model.score.toFixed(4)} / threshold ${model.threshold.toFixed(4)}`));
    if(name==='autoencoder')box.append(el('small','Reconstruction error, not a probability. Anomaly alone is advisory.'));
    if(name==='colpr_inspired')box.append(el('small','Contrastive representation + classification head. Tabular adaptation, not the published system-wide CoLPR. This score needs a tree-model positive to create an alert; it is not a calibrated ransomware probability or a SHAP explanation.'));
    const x=model.explanation;
    if(x){
      box.append(el('p',`TreeSHAP · ${x.units.replaceAll('_',' ')} · baseline ${x.base_value.toFixed(4)}. Positive values raise this model’s output; negative values lower it.`));
      const list=el('ul',undefined,'contributions');
      for(const f of [...x.features].sort((a,b)=>Math.abs(b.contribution)-Math.abs(a.contribution)).slice(0,6)){
        list.append(el('li',`${f.feature.replaceAll('_',' ')} = ${f.value.toFixed(2)}: ${f.contribution>=0?'+':''}${f.contribution.toFixed(4)}`,f.contribution>0?'contribution-up':'contribution-down'));
      }
      box.append(list,el('small','Top 6 contributions shown; all features are retained in the alert API. Missing entropy is imputed to zero using the training contract.'));
    }else if(model.explanation_error)box.append(el('p','Explanation unavailable: '+model.explanation_error));
    parent.append(box);
  }
}
function renderIncidents(){
  const list=$('incident-list');
  const opened=new Set([...list.querySelectorAll('details[open]')].map(n=>n.dataset.id));list.replaceChildren();
  for(const incident of pages.incidents){
    const detail=el('details');detail.dataset.id=incident.seq;detail.open=opened.has(String(incident.seq));
    const summary=el('summary');summary.append(badge(incident.severity),el('strong',`Incident #${incident.seq} · ${incident.endpoint_id}`),el('span',`${incident.alert_count} related alert(s)`),el('span',incident.score+' / 100','score'));
    const body=el('div',undefined,'evidence');body.append(el('p',`${date(incident.first_seen)} — ${date(incident.last_seen)}`),el('p',incident.correlation),el('p','Affected path samples: '+(incident.affected_paths.join(', ')||'Unavailable for legacy alert')));
    appendModels(body,incident.latest_evidence?.hybrid);
    const evidenceButton=el('button','Load linked alert history','secondary'), linked=el('div');let cursor=null;
    evidenceButton.addEventListener('click',async()=>{if(busy)return;busy=true;historyMode=true;$('activity-state').textContent='Browsing incident evidence · Refresh to resume live';evidenceButton.disabled=true;try{const p=new URLSearchParams({limit:'30'});if(cursor)p.set('cursor',cursor);const result=await api(`/api/incidents/${incident.seq}/alerts?${p}`);for(const a of result.items){const row=el('details'),title=el('summary',`${date(a.created_at)} · ${a.score}/100`),evidence=el('div',undefined,'evidence');evidence.append(el('p','Rules: '+a.rules.map(r=>r.signal).join(', ')));appendModels(evidence,a.hybrid);row.append(title,evidence);linked.append(row);}cursor=result.next_cursor;evidenceButton.hidden=!cursor;evidenceButton.textContent='Load older linked alerts';}catch(error){linked.append(el('p',error.message));}finally{evidenceButton.disabled=false;busy=false;}});
    body.append(evidenceButton,linked);detail.append(summary,body);list.append(detail);
  }
  if(!pages.incidents.length)empty(list,'No correlated incidents in this scope. Related alerts will appear together here.');
}
function renderEvaluation(data){
  const box=$('evaluation-results');box.replaceChildren();const report=data.report;
  if(!report){empty(box,'No evaluation report loaded. Run the evaluation command and restart the server.');return;}
  const percent=n=>n===null||n===undefined?'Not measured':(100*n).toFixed(1)+'%';
  box.append(el('p',`Evaluated ${date(report.recorded_at)} · ${data.matches_active_model?'Matches active bundle':'Does not match an active hybrid bundle'}`));
  const held=report.held_out,live=report.live_simulations;
  box.append(el('p',`Held-out active windows: recall ${percent(held.window.recall)} · false-positive rate ${percent(held.window.false_positive_rate)} · ${held.window.rows} windows`),el('p',`Held-out captures: recall ${percent(held.capture.recall)} · false-positive rate ${percent(held.capture.false_positive_rate)}`));
  if(held.component_metrics){
    const table=el('table'),head=el('tr');for(const name of ['Model','Accuracy','Recall','False-positive rate'])head.append(el('th',name));table.append(head);
    for(const [name,m] of Object.entries(held.component_metrics)){const row=el('tr');row.append(el('td',modelName(name)));for(const key of ['accuracy','recall','false_positive_rate'])row.append(el('td',percent(m[key])));table.append(row);}
    const wrap=el('div',undefined,'table-wrap');wrap.append(table);box.append(wrap);
  }
  if(held.component_metrics?.colpr_inspired&&held.without_colpr){const m=held.without_colpr;box.append(el('p',`Comparison without CoLPR-inspired voting: accuracy ${percent(m.accuracy)} · recall ${percent(m.recall)} · false-positive rate ${percent(m.false_positive_rate)}. Full hybrid accuracy: ${percent(held.window.accuracy)}.`));}
  if(held.contrastive_inference){const cost=held.contrastive_inference;box.append(el('p',`CoLPR-inspired alone: ${cost.wall_ms.median.toFixed(3)} ms median / ${cost.wall_ms.p95.toFixed(3)} ms p95 inference per window. Training is offline on the host.`));}
  if(live){
    const latency=live.detection_latency_seconds;
    box.append(el('p',`Controlled live simulations: ${live.attack_episodes} attack-like / ${live.benign_episodes} benign · recall ${percent(live.recall)} · false-positive rate ${percent(live.false_positive_rate)}`),el('p',`Detected attacks: mean latency ${latency.mean===null?'Not detected':latency.mean.toFixed(2)+'s'} · missed ${live.missed_attacks} · detected before damage proxy ${percent(live.early_detection_rate)}`));
    const ul=el('ul');for(const e of live.episodes){const lead=e.lead_before_damage_seconds;ul.append(el('li',`${e.scenario}: ${e.latency_seconds===null?'No detection':e.latency_seconds.toFixed(2)+'s latency'} · ${lead===null?'damage lead unavailable':lead.toFixed(2)+'s before damage threshold (negative = late)'} · ${e.files_changed_at_detection??'—'} files changed at detection`));}box.append(ul);
  }
  box.append(el('p',`Hybrid CPU per window: mean ${held.hybrid_cpu_ms_per_window.mean?.toFixed(2)??'—'} ms · Wall latency median ${held.hybrid_wall_ms_per_window.median?.toFixed(2)??'—'} ms / p95 ${held.hybrid_wall_ms_per_window.p95?.toFixed(2)??'—'} ms`),el('small','Windows CPU counters are quantized; the mean aggregates CPU across evaluated windows.'),el('small','Controlled simulations only, not real ransomware. Latency measures a local watcher-to-persisted-alert path; VM/network delay is not included. Damage means mutations of disposable files.'));
}
function renderWindows(){
  const body=$('window-rows');body.replaceChildren();
  for(const row of pages.windows){const tr=el('tr'),f=row.features;for(const value of [date(row.decision.window_start??row.bucket),row.endpoint_id,f.unique_files,f.modified,f.renamed,f.extension_changes,f.deleted,f.excluded])tr.append(el('td',value));const td=el('td');td.append(badge(row.decision.severity),document.createTextNode(' '+row.decision.score));tr.append(td);body.append(tr);}
  if(!pages.windows.length){const tr=el('tr'),td=el('td','Waiting for the first 10-second activity window to close.','empty');td.colSpan=9;tr.append(td);body.append(tr);}
}
function renderDatasetEvaluation(data){
  const box=$('dataset-results');box.replaceChildren();
  if(!data.report){empty(box,'No static executable evaluation report loaded.');return;}
  const report=data.report,pct=n=>(100*n).toFixed(2)+'%';
  box.append(el('p','Static executable classification · '+report.positive_class),el('p','These models are separate from the live behavioral engine.'));
  for(const experiment of report.experiments){
    box.append(el('h3',experiment.method.replaceAll('_',' ')),el('p',`${experiment.train_rows.toLocaleString()} training / ${experiment.test_rows.toLocaleString()} test rows · Seed ${experiment.seed} · ${experiment.test_rows_with_training_pattern.toLocaleString()} test rows share training feature patterns`));
    const table=el('table'),head=el('tr');for(const name of ['Model','Accuracy','Precision','Recall','F1','False positives'])head.append(el('th',name));table.append(head);
    for(const [name,m] of Object.entries(experiment.models)){const row=el('tr');row.append(el('td',name.replaceAll('_',' ')));for(const key of ['accuracy','precision','recall','f1','false_positive_rate'])row.append(el('td',pct(m[key])));table.append(row);}
    const wrap=el('div',undefined,'table-wrap');wrap.append(table);box.append(wrap);
  }
  const list=el('ul');for(const source of report.source_audits)list.append(el('li',`${source.dataset}: ${source.rows.toLocaleString()} rows audited. ${source.reason}`));box.append(list);
}
function render(){renderEvents();renderAlerts();renderWindows();renderIncidents();for(const name of Object.keys(pages))$('more-'+name).hidden=!cursors[name];}
async function refresh(reset=false){
  if(busy||!authenticated)return;busy=true;
  try{
    const fleet=await api('/api/endpoints');renderFleet(fleet.items);
    $('engine-status').textContent=fleet.detection?.mode==='hybrid'?[...(fleet.detection.models||['xgboost','random_forest','autoencoder']).map(modelName),'Rules'].join(' + '):'Rules only · ML disabled';
    if(fleet.detection?.error){$('notice').hidden=false;$('notice').textContent='ML inference failed ('+fleet.detection.error+'). Rule detection remains active.';}
    if(fleet.maintenance_error){$('notice').hidden=false;$('notice').textContent='Detection window processing failed. The server is retrying; alerts may be delayed.';}
    if(!historyMode||reset){
      const names=Object.keys(pages),data=await Promise.all(names.map(n=>api('/api/'+n+'?'+params())));
      names.forEach((n,i)=>{pages[n]=data[i].items;cursors[n]=data[i].next_cursor;});render();
      if(reset||!$('evaluation-results').hasChildNodes()){
        renderEvaluation(await api('/api/evaluation'));
        renderDatasetEvaluation(await api('/api/dataset-evaluation'));
      }
    }
    $('connection').textContent='● Server connected';$('connection').className='live-pill';$('updated').textContent='Updated '+new Date().toLocaleTimeString();
  }catch(error){$('connection').textContent='● Connection interrupted';$('connection').className='live-pill error';$('notice').hidden=false;$('notice').textContent='Cannot refresh telemetry. Last displayed data may be stale. '+error.message;}
  finally{busy=false;}
}
for(const name of Object.keys(pages))$('more-'+name).addEventListener('click',async()=>{
  if(busy)return;busy=true;historyMode=true;$('activity-state').textContent='Browsing history · Refresh to resume live';
  try{const result=await api('/api/'+name+'?'+params(cursors[name]));pages[name].push(...result.items);cursors[name]=result.next_cursor;render();}catch(error){$('notice').hidden=false;$('notice').textContent=error.message;}finally{busy=false;}
});
$('toggle-password').addEventListener('click',()=>setPasswordVisibility($('password').type==='password'));
$('password').addEventListener('input',()=>{$('login-error').textContent='';});
$('login-form').addEventListener('submit',async event=>{
  event.preventDefault();
  const button=event.target.querySelector('button[type="submit"]'),password=$('password').value;
  button.disabled=true;$('login-error').textContent='';setPasswordVisibility(false);
  try{
    await api('/auth/login',{method:'POST',body:JSON.stringify({password})});
    $('password').value='';authenticated=true;historyMode=false;
    $('login-screen').hidden=true;$('console').hidden=false;await refresh(true);
  }catch(error){
    // Do not apply an old request's failure to a password edited while waiting.
    if($('password').value===password)$('login-error').textContent=error.message;
  }finally{button.disabled=false;}
});
$('logout').addEventListener('click',async()=>{try{await api('/auth/logout',{method:'POST'});showLogin();}catch(error){$('notice').hidden=false;$('notice').textContent=error.message;}});
function reset(){historyMode=false;$('activity-state').textContent='Live · 2s refresh';refresh(true);}
$('endpoint').addEventListener('change',reset);$('refresh').addEventListener('click',reset);
setInterval(()=>refresh(),2000);
(async()=>{try{await api('/api/endpoints');authenticated=true;$('login-screen').hidden=true;$('console').hidden=false;await refresh();}catch{showLogin();}})();
