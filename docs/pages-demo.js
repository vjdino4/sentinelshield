/* Browser-side data source for GitHub Pages. */
const storageKey = 'sentinelshield-pages-events-v1';
const fixtures = {
  normal: ['Normal request', 'GET', '/catalog'],
  sql: ['SQL injection', 'GET', '/search'],
  xss: ['Cross-site scripting', 'POST', '/feedback'],
  traversal: ['Directory traversal', 'GET', '/assets'],
  lfi: ['Local file inclusion', 'GET', '/view'],
  command: ['Command injection', 'GET', '/tools'],
  burst: ['Rate limit', 'POST', '/login'],
};

function initializeDemo() {
  try {
    const stored = JSON.parse(localStorage.getItem(storageKey));
    if (Array.isArray(stored) && stored.length) return stored;
  } catch {
    // A browser can disable storage. The session still works in memory.
  }
  const seeded = [];
  const now = Date.now() / 1000;
  const keys = Object.keys(fixtures);
  for (let hour = 11; hour >= 0; hour--) {
    for (let index = 0; index < 10 + (hour % 4) * 4; index++) {
      const kind = index % 4 === 0 ? keys[1 + ((hour + index) % 6)] : 'normal';
      const [category, method, path] = fixtures[kind];
      seeded.unshift({id: seeded.length + 1, timestamp: now - hour * 3600 - 1000 + index * 35,
        ip: '192.0.2.' + (14 + (index % 5)), method, path, category, source: 'Demo',
        decision: kind === 'normal' ? 'Allowed' : kind === 'burst' ? 'Rate limited' : 'Blocked'});
    }
  }
  return seeded;
}

let demoEvents = initializeDemo();

async function demoRequest(path, options) {
  if (path === '/api/events') return Response.json(demoEvents);
  if (path !== '/api/lab') return Response.json({error: 'Unknown demo route'}, {status: 404});
  const {scenario} = JSON.parse(options.body);
  if (!Object.hasOwn(fixtures, scenario)) return Response.json({error: 'Unknown scenario'}, {status: 400});
  const [category, method, target] = fixtures[scenario];
  const ip = '198.51.100.' + (10 + Object.keys(fixtures).indexOf(scenario));
  const timestamp = Date.now() / 1000;
  const recent = demoEvents.filter(event => event.source === 'Lab' && event.ip === ip && event.timestamp > timestamp - 60).length;
  const results = [];
  for (let index = 0; index < (scenario === 'burst' ? 11 : 1); index++) {
    const limited = recent + index >= 8;
    const benign = scenario === 'normal' || scenario === 'burst';
    const event = {id: (demoEvents[0]?.id || 0) + 1, timestamp, ip, method, path: target, source: 'Lab',
      category: limited ? 'Rate limit' : benign ? 'Normal request' : category,
      decision: limited ? 'Rate limited' : benign ? 'Allowed' : 'Blocked'};
    demoEvents.unshift(event);
    results.push(event);
  }
  try {
    localStorage.setItem(storageKey, JSON.stringify(demoEvents));
  } catch {
    // Keep the current run in memory when persistent storage is unavailable.
  }
  return Response.json(results);
}

function downloadDemoCsv() {
  const fields = ['id','timestamp','ip','method','path','category','decision','source'];
  const quote = value => '"' + String(value).replaceAll('"', '""') + '"';
  const rows = demoEvents.map(event => fields.map(field => quote(event[field])).join(','));
  const url = URL.createObjectURL(new Blob([[fields.join(','), ...rows].join('\r\n')], {type:'text/csv'}));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'sentinelshield-events.csv';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
