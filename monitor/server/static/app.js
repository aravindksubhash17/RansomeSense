'use strict';
const $ = id => document.getElementById(id);
let authenticated = false, busy = false;
let historyMode = false;
let pages = {events:[],alerts:[],windows:[]}, cursors = {};
const count = n => Number(n || 0).toLocaleString();
const time = value => value ? new Date(typeof value === 'number' ? value * 1000 : value).toLocaleTimeString() : 'Never';
const date = value => new Date(typeof value === 'number' ? value * 1000 : value).toLocaleString();
function el(tag, text, cls) { const n = document.createElement(tag); if(text !== undefined) n.textContent = text; if(cls) n.className = cls; return n; }
function badge(value) { return el('span',value.replaceAll('_',' '),'badge '+value); }
function showLogin(message='') { authenticated=false; $('console').hidden=true; $('login-screen').hidden=false; $('login-error').textContent=message; }
async function api(path, options={}) {
  const response=await fetch(path,{...options,credentials:'same-origin',headers:{'Content-Type':'application/json',...(options.headers||{})}});
  if(response.status===401){ showLogin('Please sign in to continue.'); throw new Error('Sign in required'); }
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
  $('alert-count').textContent=count(items.reduce((n,e)=>n+e.alert_count,0));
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
    evidence.append(ul,el('small',`Rule configuration ${alert.config_version} · Alert recorded ${date(alert.created_at)}`),el('small','Experimental rule match. Investigate the workload before drawing a malware conclusion.'));
    details.append(summary,evidence);list.append(details);
  }
  if(!pages.alerts.length)empty(list,'No elevated or high rule matches in this scope. This does not establish that an endpoint is safe.');
}
function renderWindows(){
  const body=$('window-rows');body.replaceChildren();
  for(const row of pages.windows){const tr=el('tr'),f=row.features;for(const value of [date(row.decision.window_start??row.bucket),row.endpoint_id,f.unique_files,f.modified,f.renamed,f.extension_changes,f.deleted,f.excluded])tr.append(el('td',value));const td=el('td');td.append(badge(row.decision.severity),document.createTextNode(' '+row.decision.score));tr.append(td);body.append(tr);}
  if(!pages.windows.length){const tr=el('tr'),td=el('td','Waiting for the first 10-second activity window to close.','empty');td.colSpan=9;tr.append(td);body.append(tr);}
}
function render(){renderEvents();renderAlerts();renderWindows();for(const name of Object.keys(pages))$('more-'+name).hidden=!cursors[name];}
async function refresh(reset=false){
  if(busy||!authenticated)return;busy=true;
  try{
    const fleet=await api('/api/endpoints');renderFleet(fleet.items);
    if(fleet.maintenance_error){$('notice').hidden=false;$('notice').textContent='Detection window processing failed. The server is retrying; alerts may be delayed.';}
    if(!historyMode||reset){
      const data=await Promise.all(['events','alerts','windows'].map(n=>api('/api/'+n+'?'+params())));
      ['events','alerts','windows'].forEach((n,i)=>{pages[n]=data[i].items;cursors[n]=data[i].next_cursor;});render();
    }
    $('connection').textContent='● Server connected';$('connection').className='live-pill';$('updated').textContent='Updated '+new Date().toLocaleTimeString();
  }catch(error){$('connection').textContent='● Connection interrupted';$('connection').className='live-pill error';$('notice').hidden=false;$('notice').textContent='Cannot refresh telemetry. Last displayed data may be stale. '+error.message;}
  finally{busy=false;}
}
for(const name of ['events','alerts','windows'])$('more-'+name).addEventListener('click',async()=>{
  if(busy)return;busy=true;historyMode=true;$('activity-state').textContent='Browsing history · Refresh to resume live';
  try{const result=await api('/api/'+name+'?'+params(cursors[name]));pages[name].push(...result.items);cursors[name]=result.next_cursor;render();}catch(error){$('notice').hidden=false;$('notice').textContent=error.message;}finally{busy=false;}
});
$('login-form').addEventListener('submit',async event=>{event.preventDefault();const button=event.target.querySelector('button');button.disabled=true;try{await api('/auth/login',{method:'POST',body:JSON.stringify({password:$('password').value})});$('password').value='';authenticated=true;historyMode=false;$('login-screen').hidden=true;$('console').hidden=false;await refresh(true);}catch(error){$('login-error').textContent=error.message;}finally{button.disabled=false;}});
$('logout').addEventListener('click',async()=>{try{await api('/auth/logout',{method:'POST'});showLogin();}catch(error){$('notice').hidden=false;$('notice').textContent=error.message;}});
function reset(){historyMode=false;$('activity-state').textContent='Live · 2s refresh';refresh(true);}
$('endpoint').addEventListener('change',reset);$('refresh').addEventListener('click',reset);
setInterval(()=>refresh(),2000);
(async()=>{try{await api('/api/endpoints');authenticated=true;$('login-screen').hidden=true;$('console').hidden=false;await refresh();}catch{showLogin();}})();
