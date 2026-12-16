// OpenSAST dashboard.
//
// Findings contain attacker-influenced strings: file paths, code snippets and
// rule messages all come from the repository under analysis. Everything here is
// built with createElement/textContent rather than innerHTML so a repository
// cannot inject script into the dashboard of whoever scans it.

const $ = (id) => document.getElementById(id);
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

const state = {
  scans: [],
  selected: null,
  findings: [],
  logCursor: 0,
  poller: null,
};

async function api(path, options) {
  const res = await fetch(path, options);
  let body = null;
  try {
    body = await res.json();
  } catch {
    // Some responses (204) have no body.
  }
  if (!res.ok) {
    throw new Error((body && body.error) || `${res.status} ${res.statusText}`);
  }
  return body;
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function relativeTime(iso) {
  const then = new Date(iso);
  if (Number.isNaN(then.getTime())) return iso || '';
  const secs = Math.round((Date.now() - then.getTime()) / 1000);
  if (secs < 60) return 'just now';
  if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
  if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`;
  return `${Math.floor(secs / 86400)}d ago`;
}

// ------------------------------------------------------------------ stack ---

async function refreshStack() {
  const dot = $('stack-dot');
  const text = $('stack-text');
  try {
    const s = await api('/api/stack');
    const up = s.sonar_status === 'UP';
    dot.className = `dot ${up ? 'up' : 'down'}`;
    if (up) {
      text.textContent = s.provisioned
        ? 'SonarQube ready'
        : 'SonarQube up, not provisioned — run `opensast up`';
    } else {
      text.textContent = `SonarQube ${String(s.sonar_status).toLowerCase()} — run \`opensast up\``;
    }
  } catch {
    dot.className = 'dot down';
    text.textContent = 'cannot reach the OpenSAST API';
  }
}

async function loadEngines() {
  const wrap = $('engine-list');
  wrap.replaceChildren();
  let engines = [];
  try {
    engines = (await api('/api/engines')).engines || [];
  } catch {
    wrap.append(el('small', null, 'Could not load the engine list.'));
    return;
  }
  for (const e of engines) {
    const label = el('label');
    const box = document.createElement('input');
    box.type = 'checkbox';
    box.value = e.id;
    box.checked = e.enabled;
    box.name = 'engine';
    const copy = el('span');
    copy.append(el('span', 'name', e.id === 'sonar' ? 'SonarQube' : e.id));
    copy.append(el('span', 'why', e.purpose));
    label.append(box, copy);
    wrap.append(label);
  }
}

// ------------------------------------------------------------------ scans ---

async function loadScans() {
  try {
    state.scans = (await api('/api/scans?limit=50')).scans || [];
  } catch {
    state.scans = [];
  }
  renderScanList();
}

function renderScanList() {
  const list = $('scan-list');
  list.replaceChildren();
  if (!state.scans.length) {
    list.append(el('li', 'empty', 'No scans yet.'));
    return;
  }
  for (const s of state.scans) {
    const li = el('li');
    const btn = el('button', 'scan-item');
    btn.type = 'button';
    if (state.selected === s.id) btn.setAttribute('aria-current', 'true');

    const row1 = el('div', 'row1');
    row1.append(el('span', 'proj', s.project), el('span', 'when', relativeTime(s.started_at)));

    const row2 = el('div', 'row2');
    row2.append(el('span', `status ${s.status}`, s.status));
    const total = SEVERITIES.reduce((n, k) => n + (s.counts[k] || 0), 0);
    row2.append(el('span', null, `${total} finding${total === 1 ? '' : 's'}`));
    if (s.counts.critical) row2.append(el('span', 'pill critical', `${s.counts.critical}`));

    btn.append(row1, row2);
    btn.addEventListener('click', () => selectScan(s.id));
    li.append(btn);
    list.append(li);
  }
}

async function selectScan(id) {
  state.selected = id;
  state.logCursor = 0;
  $('log').textContent = '';
  $('results').hidden = false;
  renderScanList();
  await refreshSelected();
}

async function refreshSelected() {
  const id = state.selected;
  if (!id) return;

  const params = new URLSearchParams({
    severity: $('f-sev').value,
    engine: $('f-engine').value,
    q: $('q').value.trim(),
  });

  let data;
  try {
    data = await api(`/api/scans/${encodeURIComponent(id)}/findings?${params}`);
  } catch (e) {
    $('findings').replaceChildren(emptyState('Could not load findings', e.message));
    return;
  }
  if (state.selected !== id) return; // A different scan was picked mid-flight.

  const scan = data.scan;
  state.findings = data.findings || [];

  $('result-title').textContent = scan.project;
  const bits = [scan.status];
  if (scan.languages.length) bits.push(scan.languages.join(', '));
  bits.push(scan.engines.join(', '));
  bits.push(scan.path);
  $('result-sub').textContent = bits.join(' · ');
  if (scan.message) {
    const warn = el('span', null, ` — ${scan.message}`);
    $('result-sub').append(warn);
  }

  $('dl-html').href = `/api/scans/${encodeURIComponent(id)}/report.html`;
  $('dl-sarif').href = `/api/scans/${encodeURIComponent(id)}/report.sarif`;

  renderStats(scan.counts);
  renderFindings();

  const running = scan.status === 'running' || scan.status === 'queued';
  $('log-wrap').hidden = !running && state.logCursor === 0;
  await pumpLogs(id);

  clearInterval(state.poller);
  if (running) {
    state.poller = setInterval(() => {
      refreshSelected();
      loadScans();
    }, 2500);
  } else {
    $('log-wrap').querySelector('.log-head').replaceChildren(
      document.createTextNode('Scan log')
    );
  }
}

async function pumpLogs(id) {
  try {
    const data = await api(
      `/api/scans/${encodeURIComponent(id)}/logs?after=${state.logCursor}`
    );
    if (state.selected !== id) return;
    for (const line of data.lines || []) {
      $('log').append(document.createTextNode(`${line.line}\n`));
    }
    if ((data.lines || []).length) {
      $('log-wrap').hidden = false;
      const pre = $('log');
      pre.scrollTop = pre.scrollHeight;
    }
    state.logCursor = data.cursor;
  } catch {
    // Logs are a nicety; a failure here should not blank the findings.
  }
}

function renderStats(counts) {
  const wrap = $('stats');
  wrap.replaceChildren();
  for (const key of SEVERITIES) {
    const n = counts[key] || 0;
    const stat = el('div', `stat${n === 0 ? ' zero' : ''}`);
    stat.append(el('b', null, n), el('span', null, key));
    wrap.append(stat);
  }
}

function renderFindings() {
  const wrap = $('findings');
  wrap.replaceChildren();

  let findings = state.findings;
  if ($('f-new').checked) findings = findings.filter((f) => f.is_new);
  // Accepted findings are hidden by default but never dropped: the backlog is
  // still there, and one click shows it.
  if (!$('f-suppressed').checked) findings = findings.filter((f) => !f.suppressed);
  const cat = $('f-category').value;
  if (cat !== 'all') findings = findings.filter((f) => f.category === cat);

  if (!findings.length) {
    wrap.append(
      emptyState(
        'Nothing to show',
        state.findings.length
          ? 'No finding matches these filters. Some may be accepted via .opensast-ignore — tick "Accepted" to include them.'
          : 'This scan reported no findings. Check that the engine list covers the languages in this repository.'
      )
    );
    return;
  }

  for (const f of findings) {
    wrap.append(renderFinding(f));
  }
}

function renderFinding(f) {
  const details = el('details', `finding${f.suppressed ? ' is-suppressed' : ''}`);
  const summary = el('summary');

  const badges = el('div', 'badges');
  badges.append(el('span', `pill ${f.severity}`, f.severity));
  if (f.is_new) {
    const p = el('span', 'pill new', 'new');
    p.title = 'Not present in any earlier scan of this project';
    badges.append(p);
  }
  if (f.suppressed) {
    const p = el('span', 'pill suppressed', 'accepted');
    p.title = `Matched a rule in ${'.opensast-ignore'}; excluded from the quality gate`;
    badges.append(p);
  }
  if (f.also_reported_by && f.also_reported_by.length) {
    const p = el('span', 'pill agree', `+${f.also_reported_by.length}`);
    p.title = `Also reported by ${f.also_reported_by.join(', ')}`;
    badges.append(p);
  }

  summary.append(badges, el('div', 'f-title', f.title));
  const where = f.line > 0 ? `${f.file}:${f.line}` : f.file;
  summary.append(
    el('div', 'f-meta', `${where} · ${f.category} · ${f.engine} · ${f.rule_id}`)
  );
  details.append(summary);

  const body = el('div', 'f-body');
  if (f.description && f.description.trim() && f.description.trim() !== f.title.trim()) {
    body.append(el('p', null, f.description.trim()));
  }
  const tags = [...(f.cwe || []), ...(f.owasp || [])];
  if (tags.length) {
    const row = el('div', 'tags');
    for (const t of tags) row.append(el('span', 'tag', t));
    body.append(row);
  }
  if (f.snippet && f.snippet.trim()) {
    body.append(el('pre', null, f.snippet));
  }
  if (f.remediation) {
    const p = el('p', 'fix');
    p.append(el('strong', null, 'Fix: '), document.createTextNode(f.remediation));
    body.append(p);
  }
  if (f.reference) {
    const p = el('p');
    const a = el('a', null, 'Rule documentation');
    a.href = f.reference;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    p.append(a);
    body.append(p);
  }
  details.append(body);
  return details;
}

function emptyState(title, detail) {
  const d = el('div', 'empty-state');
  d.append(el('strong', null, title), document.createTextNode(detail));
  return d;
}

// ------------------------------------------------------------------ form ---

$('scan-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const btn = $('scan-btn');
  const err = $('scan-error');
  err.hidden = true;
  btn.disabled = true;
  btn.textContent = 'Starting…';

  const engines = [...document.querySelectorAll('input[name=engine]:checked')].map((b) => b.value);
  try {
    if (!engines.length) throw new Error('Pick at least one engine.');
    const body = {
      path: $('path').value.trim(),
      engines,
    };
    const project = $('project').value.trim();
    if (project) body.project = project;

    const created = await api('/api/scans', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    await loadScans();
    await selectScan(created.id);
  } catch (e) {
    err.textContent = e.message;
    err.hidden = false;
  } finally {
    btn.disabled = false;
    btn.textContent = 'Start scan';
  }
});

let filterTimer = null;
for (const id of ['f-sev', 'f-engine']) {
  $(id).addEventListener('change', () => refreshSelected());
}
$('f-new').addEventListener('change', renderFindings);
$('f-suppressed').addEventListener('change', renderFindings);
$('f-category').addEventListener('change', renderFindings);
$('q').addEventListener('input', () => {
  clearTimeout(filterTimer);
  filterTimer = setTimeout(() => refreshSelected(), 250);
});

// ------------------------------------------------------------------ boot ---

refreshStack();
loadEngines();
loadScans();
setInterval(refreshStack, 15000);
