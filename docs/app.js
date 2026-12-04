const icons = {
  shield: '<path d="M12 22s7-3 7-10V5l-7-3-7 3v7c0 7 7 10 7 10Z"/><path d="m9 12 2 2 4-4"/>',
  grid: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
  list: '<rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 8h8M8 12h8M8 16h5"/>',
  flask: '<path d="M9 3h6m-5 0v7L5 18a2 2 0 0 0 2 3h10a2 2 0 0 0 2-3l-5-8V3M8 15h8"/>',
  book: '<path d="M12 5v16M3 4h5a4 4 0 0 1 4 2 4 4 0 0 1 4-2h5v15h-5a4 4 0 0 0-4 2 4 4 0 0 0-4-2H3Z"/>',
  pulse: '<path d="M2 12h5l3-7 4 14 3-7h5"/>',
  ban: '<circle cx="12" cy="12" r="8"/><path d="m6.5 6.5 11 11"/>',
  clock: '<circle cx="12" cy="12" r="8"/><path d="M12 7v5l3 2"/>',
  users: '<circle cx="9" cy="8" r="3"/><path d="M3 20v-2a5 5 0 0 1 5-5h2a5 5 0 0 1 5 5v2m2-15a3 3 0 0 1 0 6m1 3a4 4 0 0 1 3 4v2"/>',
  download: '<path d="M12 3v12m-4-4 4 4 4-4M4 16v4h16v-4"/>',
};
const icon = name => '<svg viewBox="0 0 24 24" aria-hidden="true">' + icons[name] + '</svg>';
document.querySelectorAll('[data-icon]').forEach(el => { el.innerHTML = icon(el.dataset.icon); });

const categories = {
  'SQL injection': ['#60e3ce', 'SQL keywords and database function signatures.'],
  'Cross-site scripting': ['#81a8ff', 'Script and iframe tags and selected inline event handlers.'],
  'Directory traversal': ['#b89bff', 'Parent-directory segments in a path or request value.'],
  'Local file inclusion': ['#ffc175', 'Selected sensitive paths and local resource schemes.'],
  'Command injection': ['#ff8195', 'Shell separators adjacent to selected command names.'],
  'Rate limit': ['#e9a3d9', 'Traffic exceeding eight requests per source IP in 60 seconds.'],
};
const names = {overview:'Overview', events:'Event log', rules:'Detection rules', lab:'Request lab', guide:'Practical guide'};
const scenarios = {normal:'Normal request', sql:'SQL injection', xss:'Cross-site scripting', traversal:'Directory traversal', lfi:'Local file inclusion', command:'Command injection', burst:'Rate-limit burst'};
const tones = {Allowed:'cyan', Blocked:'pink', 'Rate limited':'amber'};
const root = document.querySelector('#content');
const detail = document.querySelector('#detail');
const safe = value => String(value).replace(/[&<>"']/g, ch => ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'}[ch]));
const fmt = new Intl.DateTimeFormat(undefined,{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit'});
const hourFmt = new Intl.DateTimeFormat(undefined,{hour:'2-digit',minute:'2-digit'});
const stamp = e => fmt.format(new Date(e.timestamp * 1000));
const badge = e => '<span class="decision ' + tones[e.decision] + '">' + e.decision + '</span>';
const heading = (label,title,description,actions='') => `<div class="heading"><div><div class="eyebrow">${label}</div><h1>${title}</h1><p class="sub">${description}</p></div><div class="actions">${actions}</div></div>`;
const exportButton = `<a class="btn" href="#" id="demo-export">${icon('download')} Export CSV</a>`;
const select = (name, options, chosen, label) => `<select id="${name}" aria-label="${label}">${Object.entries(options).map(([value,label]) => `<option value="${safe(value)}" ${value===chosen?'selected':''}>${safe(label)}</option>`).join('')}</select>`;
const sources = {all:'All sources', Demo:'Demo traffic', Lab:'Request lab'};
let page = 'overview';
let source = 'all';
let decision = 'all';
let logPage = 0;
let events = [];
let labResult = [];
let scenario = 'normal';
let labError = '';
let pending = false;

function visibleEvents() {
  return events.filter(e => source === 'all' || e.source === source);
}

function metric(label, value, note, symbol, color) {
  return `<article class="card"><div class="metric-top">${label}<span class="metric-icon ${color}">${icon(symbol)}</span></div><strong class="metric-value">${value.toLocaleString()}</strong><div class="metric-note">${note}</div></article>`;
}

function plot(rows) {
  const hours = 12;
  const now = Math.floor(Date.now() / 3600000) * 3600;
  const start = now - (hours - 1) * 3600;
  const bins = Array.from({length:hours}, () => ({total:0, flagged:0}));
  rows.forEach(event => {
    const bin = bins[Math.floor((event.timestamp - start) / 3600)];
    if (bin) {
      bin.total++;
      if (event.decision !== 'Allowed') bin.flagged++;
    }
  });
  const cap = Math.max(4, Math.ceil(Math.max(...bins.map(b => b.total)) / 4) * 4);
  const x = index => 32 + index * 47.5;
  const y = count => 138 - count / cap * 124;
  const coords = key => bins.map((bin,i) => x(i) + ',' + y(bin[key])).join(' ');
  const lines = Array.from({length:5}, (_, i) => {
    const value = cap*i/4;
    return `<line class="gridline" x1="32" x2="555" y1="${y(value)}" y2="${y(value)}"/><text x="24" y="${y(value)+3}" text-anchor="end">${value}</text>`;
  }).join('');
  const labels = bins.map((_, i) => i % 2 === 0 ? `<text x="${x(i)}" y="157" text-anchor="middle">${hourFmt.format(new Date((start+i*3600)*1000))}</text>` : '').join('');
  return `<svg class="plot" viewBox="0 0 568 165" role="img" aria-label="Total and flagged requests by hour over twelve hours">
    <defs><linearGradient id="area" x2="0" y2="1" gradientUnits="objectBoundingBox"><stop stop-color="#60e3ce" stop-opacity=".25"/><stop offset="1" stop-color="#60e3ce" stop-opacity="0"/></linearGradient></defs>
    ${lines}<polygon points="32,138 ${coords('total')} 554.5,138" fill="url(#area)" stroke="none"/>
    <polyline points="${coords('total')}" stroke="#60e3ce" stroke-width="2"/>
    <polyline points="${coords('flagged')}" stroke="#ff8195" stroke-width="1.7"/>${labels}</svg>`;
}

function table(rows) {
  if (!rows.length) return '<div class="empty">No events match this view.</div>';
  return `<div class="table-scroll"><table><thead><tr><th scope="col">Time</th><th scope="col">Source IP</th><th scope="col">Request</th><th scope="col">Category</th><th scope="col">Decision</th><th scope="col">Source</th><th scope="col">Details</th></tr></thead><tbody>${rows.map(e => `<tr><td>${stamp(e)}</td><td><code>${safe(e.ip)}</code></td><td><code>${safe(e.method)} ${safe(e.path)}</code></td><td>${safe(e.category)}</td><td>${badge(e)}</td><td>${safe(e.source)}</td><td><button class="row-button" data-event="${e.id}" aria-label="View event ${e.id}">View</button></td></tr>`).join('')}</tbody></table></div>`;
}

function overview() {
  const rows = visibleEvents();
  const flagged = rows.filter(e => e.decision !== 'Allowed');
  const blocked = rows.filter(e => e.decision === 'Blocked').length;
  const byIP = new Map();
  flagged.forEach(e => { byIP.set(e.ip, (byIP.get(e.ip) || 0) + 1); });
  const repeated = [...byIP].filter(([,count]) => count > 1).sort((a,b) => b[1] - a[1]);
  const categoryList = Object.entries(categories).map(([name,[color]]) => {
    const count = flagged.filter(e => e.category === name).length;
    return `<div class="category" style="--swatch:${color}"><div class="category-row"><span class="category-label">${name}</span><strong>${count}</strong></div><div class="track"><div style="width:${flagged.length ? 100*count/flagged.length : 0}%"></div></div></div>`;
  }).join('');
  return heading('SECURITY MONITOR', 'Security overview', 'Track web traffic, detection decisions, and repeated source activity.',
    select('source',sources,source,'Traffic source') + `<button class="btn primary" data-page="lab">${icon('flask')} Open request lab</button>`) +
    `<div class="metrics">
      ${metric('Total requests',rows.length,'Across selected sources','pulse','cyan')}
      ${metric('Blocked requests',blocked,'Signature matches','ban','pink')}
      ${metric('Rate-limited',flagged.length-blocked,'Request threshold exceeded','clock','amber')}
      ${metric('Flagged IPs',byIP.size,repeated.length+' flagged more than once','users','blue')}
    </div>
    <div class="split"><section class="panel"><div class="panel-heading"><div><h2>Traffic activity</h2><p class="sub">Hourly requests over the last 12 hours</p></div><div class="legend"><span style="--swatch:var(--cyan)">Total</span><span style="--swatch:var(--pink)">Flagged</span></div></div>${plot(rows)}</section>
    <section class="panel"><div class="panel-heading"><div><h2>Detection categories</h2><p class="sub">Distribution of blocked and rate-limited requests</p></div></div>${categoryList}</section></div>
    <section class="panel table-panel"><div class="panel-heading"><div><h2>Recent events</h2><p class="sub">Latest request decisions in the selected sources</p></div><button class="btn" data-page="events">View event log →</button></div>${table(rows.slice(0,6))}</section>
    <section class="panel" style="margin-top:16px"><div class="panel-heading"><div><h2>Repeatedly flagged sources</h2><p class="sub">IP addresses with two or more flagged requests</p></div></div>${repeated.length ? '<div class="table-scroll"><table><thead><tr><th scope="col">Source IP</th><th scope="col">Flagged requests</th></tr></thead><tbody>'+repeated.map(([ip,count])=>`<tr><td><code>${safe(ip)}</code></td><td>${count}</td></tr>`).join('')+'</tbody></table></div>' : '<p class="muted">No repeated sources in this view.</p>'}</section>`;
}

function eventLog() {
  const rows = visibleEvents().filter(e => decision === 'all' || decision === e.decision);
  const size = 15;
  const pages = Math.max(1, Math.ceil(rows.length / size));
  logPage = Math.min(logPage,pages-1);
  return heading('TRAFFIC MONITOR', 'Event log', 'Filter traffic and inspect individual request decisions.',exportButton) +
    `<section class="panel table-panel"><div class="panel-heading"><strong>${rows.length} events</strong><div class="actions">${select('source',sources,source,'Traffic source')}${select('decision',{all:'All decisions',Allowed:'Allowed',Blocked:'Blocked','Rate limited':'Rate limited'},decision,'Decision')}</div></div>
    ${table(rows.slice(logPage*size,(logPage+1)*size))}<div class="pagination"><span class="muted">Page ${logPage+1} of ${pages}</span><div class="actions"><button class="btn" data-step="-1" ${logPage===0?'disabled':''}>Previous</button><button class="btn" data-step="1" ${logPage+1>=pages?'disabled':''}>Next</button></div></div></section>`;
}

function rules() {
  return heading('REQUEST INSPECTION','Detection rules','Review the signatures and traffic thresholds used by the classroom inspector.') +
    '<div class="stack">' + Object.entries(categories).map(([name,[color,description]]) =>
    `<article class="panel"><h2 class="category-label" style="--swatch:${color}">${name}</h2><p class="sub">${description}</p></article>`).join('') + '</div>';
}

function lab() {
  return heading('PRACTICAL WORK','Request lab','Run preset observations and compare the resulting event records.') +
    `<div class="stack"><section class="panel"><div class="scenario"><label for="scenario"><strong>Classroom scenario</strong></label>
      ${select('scenario',scenarios,scenario,'Classroom scenario')}
      <p class="sub" id="scenario-description">${scenario==='burst'?'Records 11 requests from one simulated IP to demonstrate the eight-request limit.':scenario==='normal'?'Records a simulated normal request through the decision and logging pipeline.':'Records a simulated signature match through the decision and logging pipeline.'}</p>
      <button class="btn primary" id="run" ${pending?'disabled':''}>${icon('flask')} ${pending?'Running…':'Run scenario'}</button></div>
      ${labError?`<p class="notice" role="alert">${safe(labError)}</p>`:''}</section>
    <section class="panel table-panel"><div class="panel-heading"><div><h2>Latest run</h2><p class="sub">${labResult.length ? Object.entries(tones).map(([label]) => labResult.filter(e=>e.decision===label).length + ' ' + label.toLowerCase()).join(' · ') : 'Run a scenario to see individual results.'}</p></div></div>${labResult.length ? table(labResult) : ''}</section></div>`;
}

function guide() {
  return heading('PRACTICAL WORK','Practical guide','Document the experiment, review event records, and report detection performance.',exportButton) +
    `<div class="stack"><section class="panel"><h2>Request lifecycle</h2><p class="notice">HTTP request → signature inspection → IP rate limit → decision → SQLite event → dashboard</p><p class="sub">Preset lab scenarios supply a simulated match to the decision stage. GitHub Pages runs the classroom simulation in your browser. To inspect real HTTP requests, run the Python service using the repository setup guide.</p></section>
    <section class="panel"><h2>Experiment procedure</h2><ol class="guide-list"><li>Record the purpose and tools used. Start with a normal request and capture its decision.</li><li>Run the five preset signature categories and the rate-limit burst. Record expected and observed results for each run.</li><li>Filter the event log to Request lab. Compare time, source IP, category, and decision, and capture screenshots.</li><li>Export the log. Review recurring source IPs and explain how the rolling request window affected the burst.</li><li>Report the number of attempts, true positives, true negatives, false positives, false negatives, and accuracy. Calculate accuracy as correct classifications divided by evaluated requests. Evaluate HTTP signature accuracy separately from preset scenarios.</li><li>Summarize observed patterns and suggest changes to rules or thresholds.</li></ol></section>
    <section class="panel"><h2><label for="notes">Observation notes</label></h2><p class="sub">Notes are stored in this browser and can be downloaded for your report.</p><textarea id="notes" placeholder="Purpose, tools, procedure, observations, log interpretation, detection counts, and improvements"></textarea><button class="btn" id="download-notes">${icon('download')} Download notes</button></section></div>`;
}

const views = {overview, events:eventLog, rules, lab, guide};

function render() {
  document.querySelector('#crumb').textContent = names[page];
  document.querySelectorAll('.nav').forEach(button => {
    const active = button.dataset.page === page;
    button.classList.toggle('active', active);
    if (active) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
  });
  root.innerHTML = views[page]();
  const notes = document.querySelector('#notes');
  if (notes) notes.value = localStorage.getItem('sentinel-notes') || '';
}

async function loadEvents() {
  const response = await demoRequest('/api/events');
  if (!response.ok) throw new Error('Unable to load the event log.');
  events = await response.json();
}

function navigate() {
  const next = location.hash.slice(1);
  page = Object.hasOwn(views,next) ? next : 'overview';
  logPage = 0;
  render();
  window.scrollTo(0,0);
}

function openEvent(event) {
  if (!event) return;
  const data = {'Timestamp':stamp(event), 'Source IP':event.ip, 'Request':event.method+' '+event.path,
    'Category':event.category, 'Decision':event.decision, 'Traffic source':event.source};
  detail.innerHTML = `<div class="panel-heading"><h2>Event #${event.id}</h2><form method="dialog"><button class="btn">Close</button></form></div><dl>${Object.entries(data).map(([label,value]) => `<dt>${label}</dt><dd>${safe(value)}</dd>`).join('')}</dl>`;
  detail.showModal();
}

document.addEventListener('click', async event => {
  if (event.target.closest('#demo-export')) {
    event.preventDefault();
    downloadDemoCsv();
    return;
  }
  const button = event.target.closest('button');
  if (!button) return;
  if (button.dataset.page) { location.hash = button.dataset.page; return; }
  if (button.dataset.event) { openEvent(events.find(e => e.id === Number(button.dataset.event)) || labResult.find(e => e.id === Number(button.dataset.event))); return; }
  if (button.dataset.step) { logPage += Number(button.dataset.step); render(); return; }
  if (button.id === 'download-notes') {
    const blobURL = URL.createObjectURL(new Blob([document.querySelector('#notes').value],{type:'text/plain'}));
    const link = document.createElement('a');
    link.href = blobURL;
    link.download = 'sentinelshield-observations.txt';
    link.click();
    setTimeout(() => URL.revokeObjectURL(blobURL), 1000);
  }
  if (button.id !== 'run' || pending) return;
  pending = true;
  labError = '';
  render();
  try {
    const response = await demoRequest('/api/lab',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({scenario})});
    const result = await response.json();
    if (!response.ok) throw new Error(result.error);
    labResult = result;
    await loadEvents();
  } catch (error) {
    labError = error.message;
  } finally {
    pending = false;
    if (page === 'lab') render();
  }
});

document.addEventListener('change', event => {
  const {id,value} = event.target;
  if (id === 'source') source = value;
  else if (id === 'decision') decision = value;
  else if (id === 'scenario') scenario = value;
  else return;
  logPage = 0;
  render();
  document.getElementById(id)?.focus();
});

document.addEventListener('input', event => {
  if (event.target.id === 'notes') localStorage.setItem('sentinel-notes',event.target.value);
});

window.addEventListener('hashchange', navigate);
navigate();
loadEvents().then(render).catch(error => {
  root.insertAdjacentHTML('afterbegin', `<p class="notice" role="alert">${safe(error.message)}</p>`);
});
setInterval(async () => {
  try {
    const last = events[0]?.id;
    await loadEvents();
    if (last !== events[0]?.id && (page === 'overview' || page === 'events')) render();
  } catch {
    // A transient network error will be retried on the next poll.
  }
}, 10000);
