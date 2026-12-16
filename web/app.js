// OpenSAST console.
//
// Everything rendered here originates in the repository being scanned — file
// paths, rule messages, code snippets. The DOM is built with createElement and
// textContent throughout; innerHTML would let a scanned repository run script in
// the browser of whoever scanned it.

const $ = (id) => document.getElementById(id);

// Theme. Light is the default: the previous build followed the OS and gave
// no way to override it.
const THEME_KEY = 'opensast.theme';
function applyTheme(choice) {
  const root = document.documentElement;
  if (choice === 'auto') root.removeAttribute('data-theme');
  else root.setAttribute('data-theme', choice);
  for (const b of document.querySelectorAll('.th-btn')) {
    b.classList.toggle('is-on', b.dataset.themeSet === choice);
  }
  try { localStorage.setItem(THEME_KEY, choice); } catch { /* private mode */ }
}
function initTheme() {
  let choice = 'light';
  try { choice = localStorage.getItem(THEME_KEY) || 'light'; } catch { /* ignore */ }
  applyTheme(choice);
  for (const b of document.querySelectorAll('.th-btn')) {
    b.addEventListener('click', () => applyTheme(b.dataset.themeSet));
  }
}
const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
const CATS = [
  ['secret', 'Secrets'],
  ['dependency', 'Dependencies'],
  ['misconfig', 'Config'],
  ['code', 'Code'],
];

const state = {
  signedIn: false,
  sonarUrl: '',
  projects: [],
  scans: [],
  /** Currently shown scan id. */
  scanId: null,
  /** Currently selected SonarQube project key, when a project was clicked. */
  projectKey: null,
  findings: [],
  scan: null,
  logCursor: 0,
  poll: null,
  category: 'all',
  mode: 'url',
};

async function api(path, options) {
  const res = await fetch(path, options);
  let body = null;
  try { body = await res.json(); } catch { /* 204 and friends */ }
  if (!res.ok) throw new Error((body && body.error) || `${res.status} ${res.statusText}`);
  return body;
}

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}

function ago(iso) {
  if (!iso) return 'never analyzed';
  const t = new Date(iso);
  if (Number.isNaN(t.getTime())) return iso;
  const s = Math.round((Date.now() - t.getTime()) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  if (s < 2592000) return `${Math.floor(s / 86400)} d ago`;
  return t.toLocaleDateString();
}

const totalOf = (c) => SEVS.reduce((n, k) => n + (c?.[k] || 0), 0);

// ------------------------------------------------------------ connection --

async function refreshAuth() {
  const dot = $('conn-dot');
  const text = $('conn-text');
  let d;
  try {
    d = await api('/api/auth');
  } catch {
    dot.className = 'conn-dot down';
    text.textContent = 'OpenSAST API unreachable';
    return;
  }

  state.signedIn = d.signed_in;
  state.sonarUrl = d.sonar_url || '';
  $('btn-auth').hidden = false;

  if (d.signed_in) {
    dot.className = 'conn-dot up';
    text.textContent = `SonarQube · ${d.user.name}`;
    $('btn-auth').textContent = 'Account';
    $('btn-signout').hidden = false;
    await refreshProjects();
  } else {
    dot.className = 'conn-dot down';
    text.textContent = d.error ? 'SonarQube token rejected' : 'Not connected to SonarQube';
    $('btn-auth').textContent = 'Sign in';
    $('btn-signout').hidden = true;
    $('plist-empty')?.replaceChildren(
      document.createTextNode('Sign in to list projects.')
    );
  }
}

async function refreshImages() {
  try {
    const d = await api('/api/images');
    const missing = d.images.filter((i) => !i.present).length;
    $('images-state').textContent = missing
      ? `Analyzers ${d.images.length - missing}/${d.images.length}`
      : 'Analyzers ready';
    $('btn-images').title = missing
      ? `${missing} analyzer image(s) not downloaded yet. Click to download now.`
      : 'All analyzer images are downloaded.';
  } catch { /* non-fatal */ }
}

$('btn-images').addEventListener('click', async () => {
  const b = $('btn-images');
  b.disabled = true;
  $('images-state').textContent = 'Downloading…';
  try {
    const d = await api('/api/images', { method: 'POST' });
    $('images-state').textContent = d.failed.length
      ? `${d.failed.length} failed`
      : 'Analyzers ready';
  } catch (e) {
    $('images-state').textContent = 'Download failed';
    $('btn-images').title = e.message;
  } finally {
    b.disabled = false;
    refreshImages();
  }
});

// --------------------------------------------------------------- sign in --

$('btn-auth').addEventListener('click', () => {
  $('in-sonar-url').value = state.sonarUrl || 'http://localhost:9000';
  $('in-token').value = '';
  $('auth-err').hidden = true;
  $('auth-dlg').showModal();
});
$('btn-auth-cancel').addEventListener('click', () => $('auth-dlg').close());

$('btn-auth-go').addEventListener('click', async () => {
  const err = $('auth-err');
  err.hidden = true;
  const btn = $('btn-auth-go');
  btn.disabled = true;
  try {
    await api('/api/auth', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        token: $('in-token').value.trim(),
        url: $('in-sonar-url').value.trim(),
      }),
    });
    $('auth-dlg').close();
    await refreshAuth();
  } catch (e) {
    err.textContent = e.message;
    err.hidden = false;
  } finally {
    btn.disabled = false;
  }
});

$('btn-signout').addEventListener('click', async () => {
  await api('/api/auth', { method: 'DELETE' });
  $('auth-dlg').close();
  state.projects = [];
  renderProjects();
  await refreshAuth();
});

// -------------------------------------------------------------- projects --

async function refreshProjects() {
  try {
    state.projects = (await api('/api/projects')).projects || [];
  } catch {
    state.projects = [];
  }
  renderProjects();
}

function renderProjects() {
  const list = $('plist');
  list.replaceChildren();

  if (!state.projects.length) {
    const li = el('li', 'side-empty',
      state.signedIn ? 'No projects in SonarQube yet.' : 'Sign in to list projects.');
    li.id = 'plist-empty';
    list.append(li);
    return;
  }

  for (const p of state.projects) {
    const li = el('li');
    const b = el('button', 'prow');
    b.type = 'button';
    if (state.projectKey === p.key) b.setAttribute('aria-current', 'true');

    const top = el('div', 'prow-top');
    top.append(el('span', 'prow-name', p.name));
    const crit = p.last_opensast_scan?.counts?.critical || 0;
    if (crit) top.append(el('span', 'crit-tag', `${crit} critical`));
    b.append(top);

    const meta = el('div', 'prow-meta');
    meta.append(el('span', null, ago(p.last_analysis)));
    if (!p.scannable) {
      meta.append(el('span', 'dash', '·'));
      meta.append(el('span', 'unbound', 'no folder set'));
    }
    b.append(meta);

    b.addEventListener('click', () => selectProject(p.key));
    li.append(b);
    list.append(li);
  }
}

async function selectProject(key) {
  state.projectKey = key;
  renderProjects();
  const p = state.projects.find((x) => x.key === key);
  if (!p) return;

  if (p.last_opensast_scan) {
    await showScan(p.last_opensast_scan.id);
    return;
  }

  // Nothing scanned yet: say what is missing and let them fix it here.
  showPane('result');
  state.scanId = null;
  state.scan = null;
  $('r-title').textContent = p.name;
  $('r-sub').textContent = p.path || 'no source folder set';
  $('verdict').hidden = true;
  $('logbox').hidden = true;
  $('toolbar').hidden = true;
  renderSonarStrip(p);
  $('btn-rescan').disabled = !p.scannable;

  const box = el('div', 'nothing');
  box.append(el('strong', null, 'Not scanned by OpenSAST yet'));
  if (p.scannable) {
    box.append(document.createTextNode('Press Rescan to analyze it with all four engines.'));
  } else {
    box.append(document.createTextNode(
      'SonarQube stores analysis results, not source code, so OpenSAST needs to be told where this project lives.'
    ));
    const form = el('form', 'row-btns');
    form.style.cssText = 'justify-content:center;margin-top:14px';
    const input = document.createElement('input');
    input.type = 'text';
    input.placeholder = '~/code/' + p.key;
    input.autocomplete = 'off';
    input.spellcheck = false;
    input.style.cssText =
      'padding:6px 9px;border:1px solid var(--line);border-radius:5px;background:var(--surface);min-width:240px';
    const go = el('button', 'btn', 'Set folder');
    go.type = 'submit';
    const msg = el('p', 'err');
    msg.hidden = true;
    form.append(input, go);
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      go.disabled = true;
      try {
        await api(`/api/projects/${encodeURIComponent(p.key)}/path`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ path: input.value }),
        });
        await refreshProjects();
        await selectProject(p.key);
      } catch (e) {
        msg.textContent = e.message;
        msg.hidden = false;
      } finally {
        go.disabled = false;
      }
    });
    box.append(form, msg);
  }
  $('findings').replaceChildren(box);
}

$('btn-rescan').addEventListener('click', async () => {
  const key = state.projectKey || state.scan?.project;
  if (!key) return;
  const b = $('btn-rescan');
  b.disabled = true;
  b.textContent = 'Starting…';
  try {
    const d = await api(`/api/projects/${encodeURIComponent(key)}/scan`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({}),
    });
    await refreshScans();
    await showScan(d.id);
  } catch (e) {
    alert(e.message);
  } finally {
    b.disabled = false;
    b.textContent = 'Rescan';
  }
});

// ------------------------------------------------------------ add codebase

$('btn-add').addEventListener('click', () => {
  const f = $('add-form');
  f.hidden = !f.hidden;
  if (!f.hidden) $('in-url').focus();
});
$('btn-add-cancel').addEventListener('click', () => { $('add-form').hidden = true; });

for (const b of document.querySelectorAll('.seg-btn')) {
  b.addEventListener('click', () => {
    state.mode = b.dataset.mode;
    for (const o of document.querySelectorAll('.seg-btn')) o.classList.toggle('is-on', o === b);
    $('fld-url').hidden = state.mode !== 'url';
    $('fld-path').hidden = state.mode !== 'path';
  });
}

$('add-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const err = $('add-err');
  const btn = $('btn-add-go');
  err.hidden = true;
  btn.disabled = true;
  btn.textContent = 'Starting…';
  try {
    const payload = { scan: true };
    if (state.mode === 'url') payload.url = $('in-url').value.trim();
    else payload.path = $('in-path').value.trim();
    const name = $('in-project').value.trim();
    if (name) payload.project = name;

    const d = await api('/api/codebases', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    $('add-form').hidden = true;
    $('in-url').value = '';
    $('in-path').value = '';
    $('in-project').value = '';
    await refreshScans();
    if (d.scan_id) await showScan(d.scan_id);
    refreshProjects();
  } catch (e) {
    err.textContent = e.message;
    err.hidden = false;
  } finally {
    btn.disabled = false;
    btn.textContent = 'Add and scan';
  }
});

// ----------------------------------------------------------------- scans --

async function refreshScans() {
  try {
    state.scans = (await api('/api/scans?limit=40')).scans || [];
  } catch {
    state.scans = [];
  }
  renderScans();
}

function renderScans() {
  const list = $('slist');
  list.replaceChildren();
  if (!state.scans.length) {
    list.append(el('li', 'side-empty', 'No scans yet.'));
    return;
  }
  for (const s of state.scans) {
    const li = el('li');
    const b = el('button', 'prow');
    b.type = 'button';
    if (state.scanId === s.id) b.setAttribute('aria-current', 'true');

    const top = el('div', 'prow-top');
    top.append(el('span', 'prow-name', s.project));
    if (s.counts.critical) top.append(el('span', 'crit-tag', `${s.counts.critical} critical`));
    b.append(top);

    const meta = el('div', 'prow-meta');
    const running = s.status === 'running' || s.status === 'queued';
    meta.append(el('span', null, running ? 'running…' : `${totalOf(s.counts)} findings`));
    meta.append(el('span', 'dash', '·'));
    meta.append(el('span', null, ago(s.started_at)));
    b.append(meta);

    b.addEventListener('click', () => showScan(s.id));
    li.append(b);
    list.append(li);
  }
}

function showPane(which) {
  $('pane-welcome').hidden = which !== 'welcome';
  $('pane-result').hidden = which !== 'result';
}

async function showScan(id) {
  if (state.scanId !== id) {
    state.scanId = id;
    state.logCursor = 0;
    $('log').textContent = '';
  }
  showPane('result');
  renderScans();
  await refreshResult();
}

async function refreshResult() {
  const id = state.scanId;
  if (!id) return;

  let d;
  try {
    // No filter parameters: the full set is fetched once and every filter is
    // applied in the browser, so typing is instant instead of a round trip per
    // keystroke.
    d = await api(`/api/scans/${encodeURIComponent(id)}/findings`);
  } catch (e) {
    $('findings').replaceChildren(nothing('Could not load findings', e.message));
    return;
  }
  if (state.scanId !== id) return;

  state.scan = d.scan;
  state.findings = d.findings || [];
  const s = d.scan;

  $('r-title').textContent = s.project;
  $('r-sub').textContent = s.path;
  $('dl-html').href = `/api/scans/${encodeURIComponent(id)}/report.html`;
  $('dl-sarif').href = `/api/scans/${encodeURIComponent(id)}/report.sarif`;

  const proj = state.projects.find((p) => p.key === s.project);
  $('btn-rescan').disabled = !proj?.scannable;
  renderSonarStrip(proj);

  const running = s.status === 'running' || s.status === 'queued';
  renderVerdict(s, running);
  $('toolbar').hidden = running && !state.findings.length;
  renderChips();
  renderFindings();

  await pumpLog(id);
  $('logbox').hidden = !running && state.logCursor === 0;
  if (!running) {
    $('log-title').replaceChildren(document.createTextNode(
      s.status === 'error' ? 'Scan log — did not finish' : 'Scan log'
    ));
  }

  clearInterval(state.poll);
  if (running) {
    state.poll = setInterval(() => { refreshResult(); refreshScans(); }, 2500);
  }
}

function renderVerdict(s, running) {
  const v = $('verdict');
  v.hidden = false;
  const c = s.counts;
  const total = totalOf(c);

  // Lead with the worst level that actually has findings: that is the number
  // someone has to act on.
  const worst = SEVS.find((k) => c[k] > 0);
  v.className = 'verdict ' + (worst ? `sev-${worst}` : 'sev-clean');

  if (running && total === 0) {
    $('v-num').textContent = '…';
    $('v-label').textContent = 'scanning';
  } else if (!worst) {
    $('v-num').textContent = '0';
    $('v-label').textContent = s.status === 'error' ? 'findings — scan did not finish' : 'findings';
  } else {
    $('v-num').textContent = c[worst];
    $('v-label').textContent =
      `${worst}${c[worst] === 1 ? '' : 's'} · ${total} finding${total === 1 ? '' : 's'} total`;
  }

  const rest = $('v-rest');
  rest.replaceChildren();
  for (const k of SEVS) {
    if (worst && k === worst) continue;
    const wrap = el('div');
    const dd = el('dd', c[k] ? null : 'zero', c[k] || 0);
    wrap.append(dd, el('dt', null, k));
    rest.append(wrap);
  }

  const bar = $('v-bar');
  bar.replaceChildren();
  for (const k of SEVS) {
    if (!c[k]) continue;
    const seg = el('span');
    seg.style.flex = String(c[k]);
    seg.style.background = `var(--${k})`;
    bar.append(seg);
  }
  bar.hidden = total === 0;
}

// SonarQube grades A-E as 1.0-5.0.
const GRADES = ['A', 'B', 'C', 'D', 'E'];

function ratingCell(value) {
  const n = Math.round(parseFloat(value));
  if (!Number.isFinite(n) || n < 1 || n > 5) return null;
  const s = el('span', `rating r${n}`, GRADES[n - 1]);
  s.title = `SonarQube rating ${GRADES[n - 1]}`;
  return s;
}

function metric(label, value, opts = {}) {
  const m = el('div', 'metric' + (opts.zero ? ' is-zero' : ''));
  const v = el('div', 'mv');
  if (opts.node) v.append(opts.node);
  if (value !== null && value !== undefined) v.append(document.createTextNode(String(value)));
  m.append(v, el('div', 'mk', label));
  if (opts.title) m.title = opts.title;
  return m;
}

/** Nicely formats Sonar's technical-debt minutes. */
function debt(minutes) {
  const n = parseInt(minutes, 10);
  if (!Number.isFinite(n)) return null;
  if (n < 60) return `${n}min`;
  if (n < 480) return `${Math.round(n / 60)}h`;
  return `${Math.round(n / 480)}d`;
}

function renderSonarStrip(p) {
  const panel = $('sonar-panel');
  if (!p) { panel.hidden = true; return; }
  panel.hidden = false;

  const link = $('sp-link');
  if (p.dashboard_url) {
    link.href = p.dashboard_url;
    link.hidden = false;
  } else {
    link.hidden = true;
  }

  const m = p.measures || {};
  const num = (k) => (m[k] === undefined ? null : m[k]);
  const grid = $('metrics');
  grid.replaceChildren();

  // Quality gate first: it is the headline in Sonar too.
  if (p.sonar_gate) {
    const ok = p.sonar_gate === 'OK';
    grid.append(metric('Quality gate', null, {
      node: el('span', `gate-pill ${ok ? 'ok' : 'bad'}`, ok ? 'Passed' : 'Failed'),
      title: "SonarQube's own gate, which by default only judges new code",
    }));
  }

  const security = num('software_quality_security_issues') ?? num('vulnerabilities');
  const reliability = num('software_quality_reliability_issues') ?? num('bugs');
  const maintainability = num('software_quality_maintainability_issues') ?? num('code_smells');

  const rows = [
    ['Security issues', security, num('software_quality_security_rating') ?? num('security_rating')],
    ['Reliability issues', reliability, num('software_quality_reliability_rating') ?? num('reliability_rating')],
    ['Maintainability', maintainability, num('software_quality_maintainability_rating') ?? num('sqale_rating')],
  ];
  for (const [label, value, rating] of rows) {
    if (value === null && rating === null) continue;
    const r = rating === null ? null : ratingCell(rating);
    grid.append(metric(label, value ?? '—', { node: r, zero: value === '0' }));
  }

  if (num('security_hotspots') !== null) {
    grid.append(metric('Security hotspots', m.security_hotspots, { zero: m.security_hotspots === '0' }));
  }
  if (num('sqale_index') !== null) {
    grid.append(metric('Technical debt', debt(m.sqale_index), {
      title: 'SonarQube\u2019s estimate of the time to fix all maintainability issues',
    }));
  }
  if (num('coverage') !== null) {
    grid.append(metric('Coverage', `${m.coverage}%`, {
      zero: parseFloat(m.coverage) === 0,
      title: 'Needs a coverage report from your test run; 0% usually means none was uploaded',
    }));
  }
  if (num('duplicated_lines_density') !== null) {
    grid.append(metric('Duplication', `${m.duplicated_lines_density}%`, {
      zero: parseFloat(m.duplicated_lines_density) === 0,
    }));
  }
  if (num('ncloc') !== null) {
    grid.append(metric('Lines of code', Number(m.ncloc).toLocaleString()));
  }

  // The reason this tool exists, stated with the two numbers side by side.
  const foot = $('sp-foot');
  foot.replaceChildren();
  const sonarTotal = parseInt(num('violations') ?? '0', 10) || 0;
  const ours = state.scan ? totalOf(state.scan.counts) : 0;
  if (ours) {
    foot.append(
      document.createTextNode('SonarQube reports '),
      el('b', null, sonarTotal),
      document.createTextNode(sonarTotal === 1 ? ' issue. OpenSAST reports ' : ' issues. OpenSAST reports '),
      el('b', null, ours),
      document.createTextNode(', adding dependency CVEs, committed secrets and taint analysis that Community Edition does not cover. '),
      document.createTextNode(`Last SonarQube analysis ${ago(p.last_analysis)}.`)
    );
  } else {
    foot.append(document.createTextNode(`Last SonarQube analysis ${ago(p.last_analysis)}.`));
  }
}

function renderChips() {
  const wrap = $('chips');
  wrap.replaceChildren();
  const counts = {};
  for (const f of state.findings) counts[f.category] = (counts[f.category] || 0) + 1;

  const mk = (key, label, n) => {
    const b = el('button', 'chip' + (state.category === key ? ' is-on' : ''),
      n === null ? label : `${label} ${n}`);
    b.type = 'button';
    b.addEventListener('click', () => {
      state.category = key;
      renderChips();
      $('findings').dataset.sig = '';
      renderFindings();
    });
    return b;
  };
  wrap.append(mk('all', 'All', state.findings.length));
  for (const [key, label] of CATS) {
    if (counts[key]) wrap.append(mk(key, label, counts[key]));
  }
}

function visibleFindings() {
  let f = state.findings;
  if (!$('f-acc').checked) f = f.filter((x) => !x.suppressed);
  if ($('f-new').checked) f = f.filter((x) => x.is_new);
  if (state.category !== 'all') f = f.filter((x) => x.category === state.category);
  const q = $('q').value.trim().toLowerCase();
  if (q) {
    f = f.filter((x) =>
      x.title.toLowerCase().includes(q) ||
      x.file.toLowerCase().includes(q) ||
      x.rule_id.toLowerCase().includes(q));
  }
  return f;
}

/** Which findings the viewer has expanded, so a refresh does not close them. */
const openRows = new Set();

/** Cheap identity for the rendered list: skip the rebuild when nothing moved. */
function listSignature(list) {
  return `${state.scanId}|${list.length}|${list.map((f) => f.fingerprint).join(',')}`;
}

function renderFindings() {
  const wrap = $('findings');
  const list = visibleFindings();

  // A poll every 2.5 s used to rebuild this list wholesale, which snapped every
  // expanded finding shut and threw away the scroll position mid-read.
  const sig = listSignature(list);
  if (wrap.dataset.sig === sig && wrap.children.length) return;
  wrap.dataset.sig = sig;

  const scroll = window.scrollY;
  wrap.replaceChildren();

  if (!list.length) {
    const running = state.scan?.status === 'running' || state.scan?.status === 'queued';
    const q = $('q').value.trim();
    wrap.append(running
      ? nothing('Scanning', 'Findings appear here as each engine reports.')
      : state.findings.length
        ? nothing('Nothing matches',
            q ? `No finding mentions “${q}”. Clear the box to see all ${state.findings.length}.`
              : 'Clear the filters to see the rest.')
        : nothing('No findings', 'Every engine finished and reported nothing.'));
    return;
  }

  // Grouped by kind when nothing is filtered, because 31 dependency CVEs would
  // otherwise bury 4 committed secrets.
  if (state.category === 'all') {
    for (const [key, label] of CATS) {
      const rows = list.filter((f) => f.category === key);
      if (!rows.length) continue;
      const g = el('section', 'fgroup');
      g.append(el('h3', null, `${label} · ${rows.length}`));
      for (const f of rows) g.append(row(f));
      wrap.append(g);
    }
  } else {
    const g = el('section', 'fgroup');
    for (const f of list) g.append(row(f));
    wrap.append(g);
  }

  if (window.scrollY !== scroll) window.scrollTo({ top: scroll });
}

function row(f) {
  const d = el('details', `finding sev-${f.severity}${f.suppressed ? ' is-acc' : ''}`);
  // Restore what the viewer had open before the last refresh.
  d.open = openRows.has(f.fingerprint);
  d.addEventListener('toggle', () => {
    if (d.open) openRows.add(f.fingerprint);
    else openRows.delete(f.fingerprint);
  });
  const sum = el('summary');

  sum.append(el('span', 'sev', f.severity));
  sum.append(el('span', 'f-msg', f.title));

  const tags = el('div', 'f-tags');
  if (f.is_new && !f.suppressed) {
    const t = el('span', 'tag new', 'new');
    t.title = 'Not present in any earlier scan of this project';
    tags.append(t);
  }
  if (f.also_reported_by?.length) {
    const t = el('span', 'tag agree', `${f.also_reported_by.length + 1} engines`);
    t.title = `Reported by ${[f.engine, ...f.also_reported_by].join(', ')}`;
    tags.append(t);
  }
  if (f.suppressed) {
    const t = el('span', 'tag acc', 'accepted');
    t.title = 'Matched .opensast-ignore; excluded from the quality gate';
    tags.append(t);
  }
  sum.append(tags);

  const where = el('div', 'f-where');
  where.append(document.createTextNode(f.line > 0 ? `${f.file}:${f.line}` : f.file));
  where.append(el('span', 'sep', '·'), document.createTextNode(f.engine));
  where.append(el('span', 'sep', '·'), document.createTextNode(f.rule_id));
  sum.append(where);
  d.append(sum);

  const body = el('div', 'f-body');
  const desc = (f.description || '').trim();
  if (desc && desc !== f.title.trim()) body.append(el('p', null, desc));
  if (f.snippet?.trim()) body.append(el('pre', null, f.snippet));
  if (f.remediation) {
    const p = el('p', 'fix');
    p.append(el('strong', null, 'Fix. '), document.createTextNode(f.remediation));
    body.append(p);
  }
  const tagsList = [...(f.cwe || []), ...(f.owasp || [])];
  if (tagsList.length) {
    const c = el('div', 'cwe');
    for (const t of tagsList) c.append(el('span', null, t));
    body.append(c);
  }
  if (f.deep_link) {
    const p = el('p');
    const a = el('a', 'f-open', f.engine === 'sonar' ? 'Open in SonarQube' : 'Open in the reporting tool');
    a.href = f.deep_link;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    p.append(a);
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
  if (!body.children.length) body.append(el('p', null, 'No further detail from this engine.'));
  d.append(body);
  return d;
}

function nothing(title, detail) {
  const n = el('div', 'nothing');
  n.append(el('strong', null, title), document.createTextNode(detail));
  return n;
}

async function pumpLog(id) {
  try {
    const d = await api(`/api/scans/${encodeURIComponent(id)}/logs?after=${state.logCursor}`);
    if (state.scanId !== id) return;
    for (const l of d.lines || []) {
      $('log').append(document.createTextNode(`${l.line}\n`));
    }
    if ((d.lines || []).length) {
      $('logbox').hidden = false;
      $('log').scrollTop = $('log').scrollHeight;
    }
    state.logCursor = d.cursor;
  } catch { /* the log is a nicety; never blank the findings over it */ }
}

// ------------------------------------------------------------------ boot --

let qTimer = null;
$('q').addEventListener('input', () => {
  clearTimeout(qTimer);
  // Short coalescing window only, and no network: this filters what is already
  // loaded.
  qTimer = setTimeout(renderFindings, 60);
});
for (const id of ['f-new', 'f-acc']) {
  $(id).addEventListener('change', () => { $('findings').dataset.sig = ''; renderFindings(); });
}

(async function boot() {
  initTheme();
  await Promise.all([refreshAuth(), refreshImages(), refreshScans()]);
  // Open on the most recent scan so the console is never an empty shell.
  if (state.scans.length) await showScan(state.scans[0].id);
  else showPane('welcome');
  setInterval(refreshImages, 30000);
})();
