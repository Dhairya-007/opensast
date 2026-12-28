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
  ['license', 'Licenses'],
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
  /** Fingerprint of the finding shown in the detail pane. */
  selected: null,
};

/// Starts a promise from somewhere that cannot await it — an event handler, a
/// timer, the boot sequence — and makes the failure visible.
///
/// Without it a rejection here is an unhandled promise rejection: the refresh
/// silently stops, the dashboard keeps showing stale data, and nothing says
/// why. SonarQube's S9383 flagged all six call sites, which is the first thing
/// it reported on this codebase after three releases of not running.
function fire(promise, what) {
  Promise.resolve(promise).catch((e) => {
    console.error(`${what} failed:`, e);
  });
}

async function api(path, options) {
  const res = await fetch(path, options);
  if (res.status === 401) $('auth-banner').hidden = false;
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

/**
 * Only http(s) links are followed. Reference URLs come from engine rule
 * metadata, which is not ours: a rule pack or a custom rule source could put a
 * `javascript:` URL there, and assigning it to href would make it a one-click
 * script execution in the dashboard.
 */
function safeHref(url) {
  return typeof url === 'string' && /^https?:\/\//i.test(url) ? url : null;
}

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
    state.projects = [];
    if (!$('page-projects').hidden) renderProjectsTable();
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
    fire(refreshImages(), 'refreshing images');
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

async function signIn() {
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
}

$('btn-auth-go').addEventListener('click', signIn);
// `auth-form` is method="dialog", so Enter in the token field closed the dialog
// instead of signing in — the field looked submittable and silently was not.
$('auth-form').addEventListener('submit', (ev) => {
  ev.preventDefault();
  fire(signIn(), 'sign-in');
});

$('btn-signout').addEventListener('click', async () => {
  await api('/api/auth', { method: 'DELETE' });
  $('auth-dlg').close();
  state.projects = [];
  renderProjects();
  await refreshAuth();
});


// ---------------------------------------------------------------- charts --
//
// Severity is ordinal, not categorical: reordering it changes the meaning. So
// the chart ramp is one hue stepped light to dark. The order is carried by
// lightness, which survives every colour-vision deficiency; a hue-per-severity
// palette does not (orange and amber collapse under deuteranopia). Every
// segment is also labelled in the tooltip and the legend, so identity is never
// colour alone.

const SVGNS = 'http://www.w3.org/2000/svg';
const sv = (tag, attrs = {}) => {
  const n = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
  return n;
};
const sevColor = (k) => `var(--c-${k})`;

/** How many gridline steps divide `max` into whole numbers: 15 splits in
 * three (5, 10, 15), not four (3.75, 7.5, …). */
function tickSteps(max) {
  for (const n of [4, 5, 3, 2]) if (Number.isInteger(max / n)) return n;
  return 1;
}

/** Nice round upper bound, so gridlines land on readable numbers. */
function niceMax(v) {
  if (v <= 5) return 5;
  const mag = 10 ** Math.floor(Math.log10(v));
  for (const step of [1, 1.5, 2, 2.5, 3, 4, 5, 7.5, 10]) {
    if (v <= step * mag) return step * mag;
  }
  return 10 * mag;
}

function showTip(html, ev) {
  const tip = $('tip');
  tip.replaceChildren(html);
  tip.hidden = false;
  const r = tip.getBoundingClientRect();
  let x = ev.clientX + 14;
  let y = ev.clientY - r.height / 2;
  if (x + r.width > window.innerWidth - 8) x = ev.clientX - r.width - 14;
  tip.style.left = `${Math.max(8, x)}px`;
  tip.style.top = `${Math.max(8, Math.min(y, window.innerHeight - r.height - 8))}px`;
}
const hideTip = () => { $('tip').hidden = true; };

function tipTable(title, rows, footer) {
  const box = el('div');
  box.append(el('h4', null, title));
  const t = document.createElement('table');
  for (const [label, value, color] of rows) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    if (color) {
      const i = document.createElement('i');
      i.style.background = color;
      td.append(i);
    }
    td.append(document.createTextNode(label));
    const tv = el('td', 'v', value);
    tr.append(td, tv);
    t.append(tr);
  }
  box.append(t);
  if (footer) box.append(el('p', 'card-note', footer));
  return box;
}

/** Observers for charts drawn at their container's width, so a redraw on
 * resize never leaves the previous one running. */
const chartObservers = new WeakMap();

/**
 * Draws `paint(width)` into `host` at the host's real width, and again when
 * that width changes. Drawing to a fixed viewBox and scaling it made the axis
 * text grow and shrink with the window.
 */
function responsiveChart(host, paint) {
  chartObservers.get(host)?.disconnect();
  host.replaceChildren();
  const box = el('div', 'chart-host');
  host.append(box);
  let last = 0;
  const draw = () => {
    const w = Math.round(box.clientWidth || 720);
    if (Math.abs(w - last) < 2) return;
    last = w;
    box.replaceChildren(paint(w));
  };
  draw();
  const ro = new ResizeObserver(draw);
  ro.observe(box);
  chartObservers.set(host, ro);
}

/** A column with a rounded data-end and a square baseline. */
function columnPath(x, y, w, h, r, up = true) {
  const rr = Math.min(r, w / 2, h);
  if (h <= 0) return '';
  return up
    ? `M${x},${y + h}V${y + rr}Q${x},${y} ${x + rr},${y}H${x + w - rr}Q${x + w},${y} ${x + w},${y + rr}V${y + h}Z`
    : `M${x},${y}V${y + h - rr}Q${x},${y + h} ${x + rr},${y + h}H${x + w - rr}Q${x + w},${y + h} ${x + w},${y + h - rr}V${y}Z`;
}

/** The legend under a chart: a swatch shaped like the mark, then the name. */
function chartLegend(items) {
  const legend = el('div', 'legend');
  for (const [label, color] of items) {
    const sp = el('span');
    const i = document.createElement('i');
    i.style.background = color;
    sp.append(i, document.createTextNode(label));
    legend.append(sp);
  }
  return legend;
}

/** The table twin every chart carries: the same values without hovering. */
function chartTable(headers, rows) {
  const d = el('details', 'chart-table');
  d.append(el('summary', null, 'Show as a table'));
  const wrap = el('div', 'tbl-wrap');
  const t = el('table', 'tbl');
  const head = document.createElement('thead');
  head.append(trow(headers, true));
  const body = document.createElement('tbody');
  for (const r of rows) {
    const tr = trow(r);
    for (let i = 1; i < r.length; i++) if (typeof r[i] === 'number') tr.cells[i].className = 'num';
    body.append(tr);
  }
  t.append(head, body);
  wrap.append(t);
  d.append(wrap);
  alignHeads(t);
  return d;
}

/** X labels that would collide are thinned to every nth, keeping the last. */
function labelStep(band, minGap = 56) {
  return Math.max(1, Math.ceil(minGap / band));
}

/**
 * Stacked columns, one per scan. Discrete runs, not a continuous series, so
 * columns rather than a line: there is nothing meaningful between two scans.
 */
function stackedScanChart(host, scans, onPick) {
  if (!scans.length) {
    chartObservers.get(host)?.disconnect();
    host.replaceChildren(el('p', 'chart-empty', 'No completed scans yet.'));
    return;
  }
  const order = ['info', 'low', 'medium', 'high', 'critical'];
  const totals = scans.map((s) => totalOf(s.counts));
  const peak = totals.indexOf(Math.max(...totals));
  const labels = scanLabels(scans.map((s) => s.started_at));
  // A label with a time in it is wider, so it needs more room before thinning.
  const labelGap = labels.some((l) => l.includes(',')) ? 96 : 56;

  responsiveChart(host, (W) => {
    const H = 248;
    const pad = { t: 22, r: 12, b: 30, l: 40 };
    const plotW = W - pad.l - pad.r;
    const plotH = H - pad.t - pad.b;
    const max = niceMax(Math.max(1, ...totals));
    const band = plotW / scans.length;
    // Thin marks: never wider than 24 px, and never the whole slot.
    const barW = Math.max(6, Math.min(24, band * 0.56));
    const step = labelStep(band, labelGap);

    const svg = sv('svg', {
      class: 'chart', width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: 'img',
      'aria-label': `Findings by severity across ${scans.length} scans`,
    });

    const steps = tickSteps(max);
    for (let i = 0; i <= steps; i++) {
      const v = (max / steps) * i;
      const y = Math.round(pad.t + plotH - (v / max) * plotH) + 0.5;
      svg.append(sv('line', { class: i ? 'grid-line' : 'base-line', x1: pad.l, x2: W - pad.r, y1: y, y2: y }));
      const t = sv('text', { class: 'axis-text', x: pad.l - 10, y: y + 4, 'text-anchor': 'end' });
      t.textContent = Number.isInteger(v) ? String(v) : v.toFixed(1);
      svg.append(t);
    }

    scans.forEach((s, i) => {
      const x = pad.l + band * i + (band - barW) / 2;
      const total = totals[i];
      let y = pad.t + plotH;
      const present = order.filter((k) => s.counts[k]);
      present.forEach((k, j) => {
        const h = (s.counts[k] / max) * plotH;
        y -= h;
        const top = j === present.length - 1;
        // A 2 px surface gap above every segment but the top one separates
        // them without a border; only the top segment gets the rounded end.
        const drawH = Math.max(1, top ? h : h - 2);
        const drawY = top ? y : y + 2;
        svg.append(sv('path', { d: columnPath(x, drawY, barW, drawH, top ? 4 : 0), fill: sevColor(k) }));
      });

      // Label selectively: the latest scan and the worst one, nothing else.
      if (total && (i === scans.length - 1 || i === peak)) {
        const t = sv('text', { class: 'bar-total', x: x + barW / 2, y: y - 7, 'text-anchor': 'middle' });
        t.textContent = String(total);
        svg.append(t);
      }
      if ((scans.length - 1 - i) % step === 0) {
        const label = sv('text', { class: 'axis-text', x: x + barW / 2, y: H - pad.b + 19, 'text-anchor': 'middle' });
        label.textContent = labels[i];
        svg.append(label);
      }

      // The hit target is the whole band, bigger than the bar.
      const hit = sv('rect', {
        class: 'bar-hit', x: pad.l + band * i, y: pad.t, width: band, height: plotH,
        tabindex: 0, role: 'button', 'aria-label': `${s.project}, ${labels[i]}: ${total} findings`,
      });
      const lift = sv('rect', { class: 'bar-outline', x: pad.l + band * i + 1, y: pad.t, width: band - 2, height: plotH, rx: 4 });
      const rows = ['critical', 'high', 'medium', 'low', 'info']
        .filter((k) => s.counts[k])
        .map((k) => [k, s.counts[k], sevColor(k)]);
      const show = (ev) => showTip(
        tipTable(`${s.project} · ${labels[i]}`,
          rows.length ? rows : [['no findings', 0, null]],
          s.status === 'error' ? 'Scan did not finish' : null),
        ev);
      hit.addEventListener('mousemove', show);
      hit.addEventListener('mouseleave', hideTip);
      hit.addEventListener('focus', () => {
        const r = hit.getBoundingClientRect();
        show({ clientX: r.right, clientY: r.top + r.height / 2 });
      });
      hit.addEventListener('blur', hideTip);
      if (onPick) {
        hit.addEventListener('click', () => { hideTip(); onPick(s); });
        hit.addEventListener('keydown', (e) => {
          if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); hideTip(); onPick(s); }
        });
      }
      svg.append(hit, lift);
    });
    return svg;
  });

  host.append(chartLegend(['critical', 'high', 'medium', 'low', 'info'].map((k) => [k, sevColor(k)])));
  host.append(chartTable(
    ['Scan', 'Project', 'Critical', 'High', 'Medium', 'Low', 'Info', 'Total'],
    scans.map((s, i) => [labels[i], s.project,
      s.counts.critical || 0, s.counts.high || 0, s.counts.medium || 0,
      s.counts.low || 0, s.counts.info || 0, totalOf(s.counts)]).reverse(),
  ));
}

/**
 * Introduced versus resolved between consecutive scans, as a diverging
 * column on a shared baseline: new above, fixed below.
 */
function deltaChart(host, points) {
  if (points.length < 1) {
    chartObservers.get(host)?.disconnect();
    host.replaceChildren(el('p', 'chart-empty',
      'Two scans of this project are needed before anything can be compared.'));
    return;
  }
  const labels = scanLabels(points.map((p) => p.at));
  const labelGap = labels.some((l) => l.includes(',')) ? 96 : 56;
  responsiveChart(host, (W) => {
    const H = 210;
    const pad = { t: 18, r: 12, b: 30, l: 40 };
    const plotW = W - pad.l - pad.r;
    const plotH = H - pad.t - pad.b;
    const max = niceMax(Math.max(1, ...points.map((p) => Math.max(p.added, p.fixed))));
    const mid = Math.round(pad.t + plotH / 2) + 0.5;
    const half = plotH / 2;
    const band = plotW / points.length;
    const barW = Math.max(5, Math.min(24, band * 0.28));
    const step = labelStep(band, labelGap);

    const svg = sv('svg', {
      class: 'chart', width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: 'img',
      'aria-label': 'Findings introduced and resolved between consecutive scans',
    });
    svg.append(sv('line', { class: 'base-line', x1: pad.l, x2: W - pad.r, y1: mid, y2: mid }));
    for (const [label, y] of [[`+${max}`, pad.t], [`−${max}`, pad.t + plotH]]) {
      svg.append(sv('line', { class: 'grid-line', x1: pad.l, x2: W - pad.r, y1: y + 0.5, y2: y + 0.5 }));
      const t = sv('text', { class: 'axis-text', x: pad.l - 10, y: y + 4, 'text-anchor': 'end' });
      t.textContent = label;
      svg.append(t);
    }

    points.forEach((p, i) => {
      const cx = pad.l + band * i + band / 2;
      const ah = (p.added / max) * half;
      const fh = (p.fixed / max) * half;
      if (p.added) svg.append(sv('path', { d: columnPath(cx - barW - 1, mid - ah, barW, Math.max(1, ah - 1), 4, true), fill: 'var(--c-high)' }));
      if (p.fixed) svg.append(sv('path', { d: columnPath(cx + 1, mid + 1, barW, Math.max(1, fh - 1), 4, false), fill: 'var(--ok)' }));
      if ((points.length - 1 - i) % step === 0) {
        const label = sv('text', { class: 'axis-text', x: cx, y: H - pad.b + 19, 'text-anchor': 'middle' });
        label.textContent = labels[i];
        svg.append(label);
      }
      const hit = sv('rect', {
        class: 'bar-hit', x: pad.l + band * i, y: pad.t, width: band, height: plotH,
        tabindex: 0, 'aria-label': `${labels[i]}: ${p.added} introduced, ${p.fixed} resolved`,
      });
      const lift = sv('rect', { class: 'bar-outline', x: pad.l + band * i + 1, y: pad.t, width: band - 2, height: plotH, rx: 4 });
      const show = (ev) => showTip(tipTable(labels[i], [
        ['introduced', p.added, 'var(--c-high)'],
        ['resolved', p.fixed, 'var(--ok)'],
      ]), ev);
      hit.addEventListener('mousemove', show);
      hit.addEventListener('mouseleave', hideTip);
      hit.addEventListener('focus', () => {
        const r = hit.getBoundingClientRect();
        show({ clientX: r.right, clientY: r.top + r.height / 2 });
      });
      hit.addEventListener('blur', hideTip);
      svg.append(hit, lift);
    });
    return svg;
  });
  host.append(chartLegend([['introduced', 'var(--c-high)'], ['resolved', 'var(--ok)']]));
  host.append(chartTable(['Scan', 'Introduced', 'Resolved'],
    points.map((p, i) => [labels[i], p.added, p.fixed]).reverse()));
}

function shortDate(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

/**
 * Labels for a chart's scans: the date, and the time as well wherever two
 * scans share a day, so two bars never carry the same label.
 */
function scanLabels(isos) {
  const days = isos.map(shortDate);
  const twice = new Set(days.filter((d, i) => days.indexOf(d) !== i));
  return isos.map((iso, i) => {
    if (!twice.has(days[i])) return days[i];
    const t = new Date(iso).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
    return `${days[i]}, ${t}`;
  });
}

// ----------------------------------------------------------- data loads --

async function refreshProjects() {
  try {
    state.projects = (await api('/api/projects')).projects || [];
  } catch {
    // Not signed in, or SonarQube is down: the projects view says so.
    state.projects = [];
  }
  if (!$('page-projects').hidden) renderProjectsTable();
  if (!$('page-overview').hidden) renderOverview();
}

async function refreshScans() {
  try {
    state.scans = (await api('/api/scans?limit=60')).scans || [];
  } catch {
    state.scans = [];
  }
  if (!$('page-scans').hidden) renderScansTable();
  if (!$('page-overview').hidden) renderOverview();
}

// ---------------------------------------------------------------- router --

const VIEWS = ['overview', 'projects', 'scans', 'project', 'add', 'welcome'];

function showPage(name) {
  for (const v of VIEWS) {
    const node = $(`page-${v}`);
    if (node) node.hidden = v !== name;
  }
  // A project page belongs under Projects in the nav.
  const section = name === 'project' ? 'projects' : name;
  for (const item of document.querySelectorAll('.nav-item[data-view]')) {
    item.classList.toggle('is-on', item.dataset.view === section);
    if (item.dataset.view === section) item.setAttribute('aria-current', 'page');
    else item.removeAttribute('aria-current');
  }
  hideTip();
}

function go(hash) {
  if (location.hash === hash) fire(route(), 'routing');
  else location.hash = hash;
}

async function route() {
  const h = location.hash.replace(/^#\/?/, '');
  const [what, arg, fp] = h.split('/');

  if (what === 'add') { showPage('add'); setAddMode($('add-form').dataset.mode || 'url'); return; }
  if (what === 'projects') { showPage('projects'); renderProjectsTable(); return; }
  if (what === 'scans') { showPage('scans'); renderScansTable(); return; }
  if (what === 'project' && arg) { await openProject(decodeURIComponent(arg)); return; }
  if (what === 'scan' && arg) {
    await openScan(decodeURIComponent(arg));
    // `#/scan/<id>/<fingerprint>` opens one finding: a link to send someone.
    if (fp) await select(decodeURIComponent(fp));
    return;
  }

  // Default: the overview, unless there is nothing to show yet.
  if (!state.scans.length && !state.projects.length) { showPage('welcome'); return; }
  showPage('overview');
  renderOverview();
}

window.addEventListener('hashchange', route);

// -------------------------------------------------------------- overview --

function renderOverview() {
  const done = state.scans.filter((s) => s.status === 'passed' || s.status === 'failed');
  // Newest first from the API: the first scan of a project is its latest,
  // the second its previous, which is what each change is measured against.
  const latestBy = new Map();
  const prevBy = new Map();
  for (const s of done) {
    if (!latestBy.has(s.project)) latestBy.set(s.project, s);
    else if (!prevBy.has(s.project)) prevBy.set(s.project, s);
  }
  const latest = [...latestBy.values()];
  const sum = (list, k) => list.reduce((n, s) => n + (k ? s.counts[k] || 0 : totalOf(s.counts)), 0);
  const withPrev = latest.filter((s) => prevBy.has(s.project));
  const change = (k) => withPrev.length
    ? sum(withPrev, k) - sum(withPrev.map((s) => prevBy.get(s.project)), k)
    : null;

  const crit = sum(latest, 'critical');
  const n = latest.length;
  const hero = $('ov-hero-num').parentElement;
  hero.classList.toggle('is-bad', crit > 0);
  hero.classList.toggle('is-good', n > 0 && crit === 0);
  $('ov-hero-num').textContent = String(crit);
  $('ov-hero-title').textContent = crit
    ? `open critical finding${crit === 1 ? '' : 's'} across ${n} project${n === 1 ? '' : 's'}`
    : n ? `No open critical findings across ${n} project${n === 1 ? '' : 's'}` : 'No completed scans yet';
  const failing = latest.filter((s) => s.status === 'failed').length;
  $('ov-lede').textContent = n
    ? `${sum(latest)} findings in all, from the latest scan of each project. ` +
      (failing ? `${failing} of ${n} fail${failing === 1 ? 's' : ''} the quality gate.` : 'Every project passes its quality gate.')
    : 'Scan a codebase to see where it stands.';

  const tiles = $('ov-tiles');
  tiles.replaceChildren();
  // Up is bad for every count here: a delta is coloured by that, not by sign.
  const tile = (label, num, delta, sub, cls) => {
    const t = el('div', `tile${cls ? ' ' + cls : ''}`);
    t.append(el('div', 't-lab', label), el('div', 't-num', num));
    if (delta === null || delta === undefined) {
      if (sub) t.append(el('div', 't-sub', sub));
    } else {
      const d = el('div', `t-delta ${delta > 0 ? 'up-bad' : delta < 0 ? 'down-good' : 'flat'}`,
        delta > 0 ? `+${delta} vs previous scan` : delta < 0 ? `\u2212${-delta} vs previous scan` : 'No change vs previous scan');
      t.append(d);
    }
    return t;
  };
  const high = sum(latest, 'high');
  tiles.append(
    tile('High', high, change('high'), 'across all projects', high ? '' : 'muted'),
    tile('All findings', sum(latest), change(null), `${n} project${n === 1 ? '' : 's'}`),
    tile('Failing the gate', `${failing} of ${n}`, null, failing ? 'projects, latest scans' : 'every project passes', failing ? 'crit' : (n ? 'good' : 'muted')),
    tile('Scans run', done.length, null, done[0] ? `latest ${ago(done[0].started_at)}` : 'none yet', 'muted'),
  );

  // Oldest first: a trend reads left to right.
  stackedScanChart($('ov-chart'), [...done].reverse().slice(-24), (s) => go(`#/scan/${s.id}`));

  const cards = $('ov-projects');
  cards.replaceChildren();
  latest.sort((a, b) =>
    (b.counts.critical - a.counts.critical) ||
    (b.counts.high - a.counts.high) ||
    (totalOf(b.counts) - totalOf(a.counts)));
  if (!latest.length) cards.append(nothing('No projects yet', 'Add a codebase to scan it.'));
  for (const s of latest) cards.append(projectCard(s));
}

/** One project, as its latest scan left it. */
function projectCard(s) {
  const c = s.counts;
  const a = el('a', 'pcard');
  a.href = `#/project/${encodeURIComponent(s.project)}`;

  const top = el('div', 'pc-top');
  top.append(el('span', 'pc-name', s.project), gateBadge(s));
  a.append(top);

  const figs = el('div', 'pc-figs');
  const fig = (num, label, cls) => {
    const f = el('div', `pc-fig${cls ? ' ' + cls : ''}`);
    f.append(el('b', null, num), el('span', null, label));
    return f;
  };
  figs.append(
    fig(c.critical || 0, 'critical', c.critical ? 'crit' : 'zero'),
    fig(c.high || 0, 'high', c.high ? '' : 'zero'),
    fig(totalOf(c), 'total', totalOf(c) ? '' : 'zero'),
  );
  a.append(figs, segBar(c));

  const foot = el('div', 'pc-foot');
  foot.append(el('span', null, `Scanned ${ago(s.started_at)}`),
    el('span', null, `${s.engines.length} engine${s.engines.length === 1 ? '' : 's'}`));
  a.append(foot);
  return a;
}

/** The severity mix as a thin bar: no text on it, the figures carry it. */
function segBar(c) {
  const bar = el('div', 'segbar');
  bar.setAttribute('role', 'img');
  bar.setAttribute('aria-label', SEVS.map((k) => `${c[k] || 0} ${k}`).join(', '));
  for (const k of SEVS) {
    if (!c[k]) continue;
    const seg = el('span');
    seg.style.flex = String(c[k]);
    seg.style.background = sevColor(k);
    bar.append(seg);
  }
  return bar;
}

/** The quality gate's verdict on a scan, as a badge. */
function gateBadge(s) {
  const running = s.status === 'running' || s.status === 'queued';
  const b = el('span', 'gate');
  if (running) { b.classList.add('run'); b.textContent = 'Scanning'; }
  else if (s.status === 'passed') { b.classList.add('ok'); b.textContent = 'Gate passed'; }
  else if (s.status === 'failed') { b.classList.add('bad'); b.textContent = s.message ? 'Gate failed \u2014 incomplete' : 'Gate failed'; }
  else { b.classList.add('bad'); b.textContent = 'Did not finish'; }
  return b;
}

/** Right-aligns a header over a column whose cells are numbers, so a count
 * sits under its label instead of across the column from it, and labels
 * every cell with its header for the stacked layout phones get. */
function alignHeads(tbl) {
  const first = tbl.tBodies[0] && tbl.tBodies[0].rows[0];
  if (!first || !tbl.tHead) return;
  const heads = [...tbl.tHead.rows[0].cells];
  heads.forEach((th, i) => {
    if (first.cells[i] && first.cells[i].classList.contains('num')) th.classList.add('num');
  });
  for (const tr of tbl.tBodies[0].rows) {
    [...tr.cells].forEach((td, i) => { td.dataset.l = heads[i] ? heads[i].textContent : ''; });
  }
}

function trow(cells, isHead) {
  const tr = document.createElement('tr');
  for (const c of cells) {
    const cell = document.createElement(isHead ? 'th' : 'td');
    cell.textContent = String(c);
    tr.append(cell);
  }
  return tr;
}

// -------------------------------------------------------------- projects --

function renderProjectsTable() {
  $('pr-lede').textContent = state.signedIn
    ? `${state.projects.length} project${state.projects.length === 1 ? '' : 's'} in SonarQube at ${state.sonarUrl}.`
    : 'Connect SonarQube to list its projects here. Codebases you add are listed under Scans.';

  const tbl = $('pr-table');
  tbl.replaceChildren();
  const head = document.createElement('thead');
  head.append(trow(['Project', 'Sonar gate', 'Sonar issues', 'OpenSAST', 'Critical', 'Source folder', 'Last analysis'], true));
  tbl.append(head);
  const body = document.createElement('tbody');

  for (const p of state.projects) {
    const s = p.last_opensast_scan;
    const tr = trow([
      p.name,
      p.sonar_gate === 'OK' ? 'Passed' : (p.sonar_gate || '—'),
      p.measures?.violations ?? '—',
      s ? totalOf(s.counts) : '—',
      s?.counts?.critical || '—',
      p.path ? p.path.split('/').slice(-2).join('/') : 'not set',
      ago(p.last_analysis),
    ]);
    tr.cells[0].className = 'name';
    for (let i = 2; i <= 4; i++) tr.cells[i].className = 'num';
    if (s?.counts?.critical) tr.cells[4].className = 'num pill-crit';
    // Both branches of this were 'dim' — the condition decided nothing.
    // Whether a path is set is already carried by the cell text ("not set")
    // and by the title below, so the class is simply constant. Found by
    // SonarQube's S3923, which is also the first thing that engine reported
    // here after three releases of not running at all.
    tr.cells[5].className = 'dim';
    tr.cells[5].title = p.path || 'SonarQube does not store source, so OpenSAST needs the folder before it can scan';
    tr.cells[6].className = 'dim';
    tr.addEventListener('click', () => go(`#/project/${encodeURIComponent(p.key)}`));
    body.append(tr);
  }
  if (!state.projects.length) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 7;
    td.className = 'dim';
    td.textContent = state.signedIn ? 'No projects in SonarQube yet.' : 'Not connected to SonarQube.';
    tr.append(td);
    body.append(tr);
  }
  tbl.append(body);
  alignHeads(tbl);
}

// ----------------------------------------------------------------- scans --

/// `passed` and `failed` are the quality gate's verdict, not the scan's. A
/// column headed Status reading "failed" says the run broke, which is what
/// `error` means and is a different thing entirely. A failed gate carrying a
/// message means an engine did not finish, and says so: the counts are short.
function scanResult(s) {
  const status = s.status;
  if (status === 'passed') return 'gate passed';
  if (status === 'failed') return s.message ? 'gate failed — incomplete' : 'gate failed';
  if (status === 'error') return 'did not finish';
  return status;
}

function renderScansTable() {
  const tbl = $('sc-table');
  tbl.replaceChildren();
  const head = document.createElement('thead');
  head.append(trow(['Project', 'Result', 'Critical', 'High', 'Total', 'Engines', 'When'], true));
  tbl.append(head);
  const body = document.createElement('tbody');
  for (const s of state.scans) {
    const running = s.status === 'running' || s.status === 'queued';
    const tr = trow([
      s.project,
      running ? 'running' : scanResult(s),
      s.counts.critical || '—',
      s.counts.high || '—',
      running ? '—' : totalOf(s.counts),
      s.engines.join(', '),
      ago(s.started_at),
    ]);
    tr.cells[0].className = 'name';
    for (let i = 2; i <= 4; i++) tr.cells[i].className = 'num';
    if (s.counts.critical) tr.cells[2].className = 'num pill-crit';
    tr.cells[5].className = 'dim';
    tr.cells[6].className = 'dim';
    tr.addEventListener('click', () => go(`#/scan/${s.id}`));
    body.append(tr);
  }
  if (!state.scans.length) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 7; td.className = 'dim'; td.textContent = 'No scans yet.';
    tr.append(td); body.append(tr);
  }
  tbl.append(body);
  alignHeads(tbl);
}

// --------------------------------------------------------------- project --

let currentTab = 'findings';

for (const t of document.querySelectorAll('.tab')) {
  t.addEventListener('click', () => setTab(t.dataset.tab));
}

function setTab(name) {
  currentTab = name;
  for (const t of document.querySelectorAll('.tab')) {
    t.classList.toggle('is-on', t.dataset.tab === name);
    t.setAttribute('aria-selected', String(t.dataset.tab === name));
  }
  for (const n of ['findings', 'trends', 'sonar']) {
    $(`tab-${n}`).hidden = n !== name;
  }
  if (name === 'trends') fire(loadTrend(), 'loading the trend');
  hideTip();
}

/** Opens a project: its newest scan, plus SonarQube's view of it. */
async function openProject(key) {
  state.projectKey = key;
  showPage('project');

  const p = state.projects.find((x) => x.key === key || x.name === key);
  const newest = state.scans.find((s) => s.project === key);

  $('p-title').textContent = p?.name || key;
  $('btn-rescan').disabled = !(p?.scannable) && !newest;
  renderSonarPanel(p);

  if (newest) {
    await openScan(newest.id, true);
  } else {
    state.scanId = null;
    state.scan = null;
    state.findings = [];
    $('p-sub').textContent = p?.path || 'no source folder set';
    $('verdict').hidden = true;
    $('toolbar').hidden = true;
    $('findings').dataset.sig = '';
    $('findings').replaceChildren(needsFolder(p));
  }
  setTab(currentTab === 'sonar' && !p ? 'findings' : currentTab);
}

function needsFolder(p) {
  const box = el('div', 'nothing');
  box.append(el('strong', null, 'Not scanned by OpenSAST yet'));
  if (p?.scannable) {
    box.append(document.createTextNode('Press Rescan to analyze it with every engine.'));
    return box;
  }
  box.append(document.createTextNode(
    'SonarQube stores analysis results, not source code, so OpenSAST needs to be told where this project lives.'));
  const form = el('form', 'row-btns');
  form.style.cssText = 'justify-content:center;margin-top:14px';
  const input = document.createElement('input');
  input.type = 'text';
  input.placeholder = `~/code/${p?.key || 'project'}`;
  input.autocomplete = 'off';
  input.spellcheck = false;
  input.style.cssText = 'padding:6px 9px;border:1px solid var(--line);border-radius:5px;background:var(--surface);min-width:240px';
  const go2 = el('button', 'btn', 'Set folder');
  go2.type = 'submit';
  const msg = el('p', 'err'); msg.hidden = true;
  form.append(input, go2);
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    go2.disabled = true;
    try {
      await api(`/api/projects/${encodeURIComponent(p.key)}/path`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ path: input.value }),
      });
      await refreshProjects();
      await openProject(p.key);
    } catch (e) {
      msg.textContent = e.message; msg.hidden = false;
    } finally { go2.disabled = false; }
  });
  box.append(form, msg);
  return box;
}

async function openScan(id, keepPage) {
  if (state.scanId !== id) {
    state.scanId = id;
    state.logCursor = 0;
    state.selected = null;
    state.wasRunning = false;
    $('logbox').open = false;
    $('log').textContent = '';
    $('findings').dataset.sig = '';
    closeCode();
  }
  if (!keepPage) showPage('project');
  await refreshResult();
}

async function refreshResult() {
  const id = state.scanId;
  if (!id) return;

  let d;
  try {
    d = await api(`/api/scans/${encodeURIComponent(id)}/findings`);
  } catch (e) {
    $('findings').replaceChildren(nothing('Could not load findings', e.message));
    return;
  }
  if (state.scanId !== id) return;

  state.scan = d.scan;
  state.findings = d.findings || [];
  const s = d.scan;
  state.projectKey = s.project;

  $('p-title').textContent = s.project;
  $('p-sub').textContent = s.path;
  $('dl-html').href = `/api/scans/${encodeURIComponent(id)}/report.html`;
  $('dl-sarif').href = `/api/scans/${encodeURIComponent(id)}/report.sarif`;

  const p = state.projects.find((x) => x.key === s.project || x.name === s.project);
  $('btn-rescan').disabled = !p?.scannable;
  renderSonarPanel(p);

  const running = s.status === 'running' || s.status === 'queued';
  renderVerdict(s, running);
  $('toolbar').hidden = running && !state.findings.length;
  renderChips();
  renderFindings();

  await pumpLog(id);
  $('logbox').hidden = !running && state.logCursor === 0;
  // Open while the engines are working, so progress is visible; closed once
  // the result is in, so the findings come first.
  if (running) $('logbox').open = true;
  else if (state.wasRunning) $('logbox').open = false;
  state.wasRunning = running;
  $('kbd-hint').hidden = $('toolbar').hidden || !state.findings.length;
  if (!running) {
    $('log-title').replaceChildren(document.createTextNode(
      s.status === 'error' ? 'Scan log — did not finish' : 'Scan log'));
  }

  clearInterval(state.poll);
  if (running) {
    state.poll = setInterval(() => {
      fire(refreshResult(), 'refreshing the result');
      fire(refreshScans(), 'refreshing scans');
    }, 2500);
  }
}

function renderVerdict(s, running) {
  const gate = $('p-gate');
  const badge = gateBadge(s);
  gate.className = badge.className;
  gate.textContent = badge.textContent;
  gate.hidden = false;

  const v = $('verdict');
  v.hidden = false;
  const c = s.counts;
  const total = totalOf(c);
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
    wrap.append(el('dd', c[k] ? null : 'zero', c[k] || 0), el('dt', null, k));
    rest.append(wrap);
  }

  const bar = $('v-bar');
  bar.replaceChildren();
  for (const k of SEVS) {
    if (!c[k]) continue;
    const seg = el('span');
    seg.style.flex = String(c[k]);
    seg.style.background = sevColor(k);
    bar.append(seg);
  }
  bar.hidden = total === 0;
}

$('btn-rescan').addEventListener('click', async () => {
  const key = state.projectKey || state.scan?.project;
  if (!key) return;
  const b = $('btn-rescan');
  b.disabled = true; b.textContent = 'Starting…';
  try {
    const d = await api(`/api/projects/${encodeURIComponent(key)}/scan`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({}),
    });
    await refreshScans();
    setTab('findings');
    await openScan(d.id);
  } catch (e) {
    alert(e.message);
  } finally { b.disabled = false; b.textContent = 'Rescan'; }
});

// ---------------------------------------------------------------- trends --

async function loadTrend() {
  const key = state.projectKey;
  if (!key) return;
  let points = [];
  let fix = null;
  try {
    const d = await api(`/api/projects/${encodeURIComponent(key)}/trend`);
    points = d.points || [];
    fix = d.fix || null;
  } catch { /* shown as the empty state below */ }

  const tiles = $('tr-tiles');
  tiles.replaceChildren();
  const first = points[0];
  const last = points[points.length - 1];
  const prev = points.length > 1 ? points[points.length - 2] : null;

  const tile = (num, label, sub, cls) => {
    const t = el('div', `tile${cls ? ' ' + cls : ''}`);
    t.append(el('div', 't-num', num), el('div', 't-lab', label));
    if (sub) t.append(el('div', 't-sub', sub));
    return t;
  };

  if (last) {
    const delta = prev ? totalOf(last.counts) - totalOf(prev.counts) : 0;
    tiles.append(
      tile(totalOf(last.counts), 'Findings now', `latest scan · ${ago(last.started_at)}`),
      tile(last.counts.critical || 0, 'Critical now', 'latest scan', last.counts.critical ? 'crit' : 'good'),
      tile(prev ? (delta > 0 ? `+${delta}` : delta < 0 ? `\u2212${-delta}` : '0') : '—', 'Change', prev ? 'since the previous scan' : 'needs two scans',
        !prev ? 'muted' : (delta > 0 ? 'crit' : (delta < 0 ? 'good' : 'muted'))),
      tile(prev ? last.fixed : '—', 'Resolved', prev ? 'since the previous scan' : 'needs two scans',
        prev && last.fixed ? 'good' : 'muted'),
      tile(points.length, 'Scans', first ? `first ${ago(first.started_at)}` : '', 'muted'),
    );
  } else {
    tiles.append(tile('—', 'No completed scans', 'run a scan to start a history', 'muted'));
  }

  stackedScanChart($('tr-chart'), points.map((p) => ({
    counts: p.counts, started_at: p.started_at, project: state.projectKey, status: p.status, id: p.id,
  })), (s) => { setTab('findings'); go(`#/scan/${s.id}`); });

  renderFixTable(fix);

  deltaChart($('tr-delta'), points.slice(1).map((p) => ({
    at: p.started_at, added: p.added, fixed: p.fixed,
  })));
}

/** Days, said the way a person would: "under a day", "3 days", "5 weeks". */
function inDays(d) {
  if (d === null || d === undefined) return '\u2014';
  if (d < 1) return 'under a day';
  if (d < 14) return `${Math.round(d)} day${Math.round(d) === 1 ? '' : 's'}`;
  if (d < 90) return `${Math.round(d / 7)} weeks`;
  return `${Math.round(d / 30)} months`;
}

/** Median time to fix and the oldest still open, per severity. */
function renderFixTable(fix) {
  const tbl = $('tr-fix');
  tbl.replaceChildren();
  const rows = (fix?.by_severity || []).filter((r) => r.fixed || r.open);
  $('tr-fix-card').hidden = !rows.length;
  if (!rows.length) return;
  const head = document.createElement('thead');
  head.append(trow(['Severity', 'Fixed', 'Median time to fix', 'Still open', 'Oldest open'], true));
  const body = document.createElement('tbody');
  for (const r of rows) {
    const tr = trow([r.severity, r.fixed, inDays(r.median_days_to_fix), r.open, inDays(r.oldest_open_days)]);
    tr.cells[0].className = 'name';
    tr.cells[1].className = 'num';
    tr.cells[3].className = 'num';
    if (r.severity === 'critical' && r.open) tr.cells[4].className = 'pill-crit';
    body.append(tr);
  }
  tbl.append(head, body);
  alignHeads(tbl);
  $('tr-fix-note').textContent = 'From the scan a finding first appeared in to the first scan without it.' +
    (fix.skipped_incomplete ? ` ${fix.skipped_incomplete} scan${fix.skipped_incomplete === 1 ? '' : 's'} with a failed engine left out: a finding missing from one was not fixed, it was not looked for.` : '');
}

// ---------------------------------------------------------- sonar panel --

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

function renderSonarPanel(p) {
  const tab = document.querySelector('.tab[data-tab="sonar"]');
  if (tab) tab.hidden = !p;
  if (!p) return;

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
      const h = el('h3', null, label);
      h.append(el('span', 'n', String(rows.length)));
      const box = el('div', 'fbox');
      for (const f of rows) box.append(row(f));
      g.append(h, box);
      wrap.append(g);
    }
  } else {
    const g = el('section', 'fgroup');
    const box = el('div', 'fbox');
    for (const f of list) box.append(row(f));
    g.append(box);
    wrap.append(g);
  }

  if (window.scrollY !== scroll) window.scrollTo({ top: scroll });
}

function row(f) {
  const d = el('div', `finding sev-${f.severity}${f.suppressed ? ' is-acc' : ''}` +
    (state.selected === f.fingerprint ? ' is-sel' : ''));
  d.dataset.fp = f.fingerprint;

  const b = el('button', 'f-row');
  b.type = 'button';
  b.append(el('span', 'sev', f.severity));
  b.append(el('span', 'f-msg', f.title));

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
  b.append(tags);

  const where = el('div', 'f-where');
  where.append(document.createTextNode(f.line > 0 ? `${f.file}:${f.line}` : f.file));
  where.append(el('span', 'sep', '\u00b7'), document.createTextNode(f.engine));
  where.append(el('span', 'sep', '\u00b7'), document.createTextNode(f.rule_id));
  b.append(where);

  b.addEventListener('click', () => select(f.fingerprint));
  d.append(b);
  return d;
}

/** Shows one finding in the detail pane, with its code. */
async function select(fp) {
  state.selected = fp;
  const f = state.findings.find((x) => x.fingerprint === fp);
  if (!f) return;

  for (const n of document.querySelectorAll('.finding')) {
    n.classList.toggle('is-sel', n.dataset.fp === fp);
  }
  $('workspace').classList.add('with-code');
  $('codepane').hidden = false;

  $('cp-sev').className = `cp-sev ${f.severity}`;
  $('cp-sev').textContent = f.severity;
  $('cp-title').textContent = f.title;

  const meta = $('cp-meta');
  meta.replaceChildren();
  // Where it is comes first: it is the one thing every finding has and the
  // first thing a reader looks for. It used to appear only in the code box's
  // header, which is hidden for a finding with no line and no snippet.
  if (f.file) {
    const loc = el('span', 'cp-loc', f.line > 0 ? `${f.file}:${f.line}` : f.file);
    loc.title = 'Location in the scanned codebase';
    meta.append(loc);
  }
  meta.append(el('span', null, f.engine));
  meta.append(el('span', null, f.rule_id));
  meta.append(el('span', null, f.category));
  const deep = safeHref(f.deep_link);
  if (deep) {
    const a = el('a', null, f.engine === 'sonar' ? 'Open in SonarQube \u2197' : 'Open in tool \u2197');
    a.href = deep; a.target = '_blank'; a.rel = 'noopener noreferrer';
    meta.append(a);
  }
  const ref = safeHref(f.reference);
  if (ref) {
    const a = el('a', null, 'Rule docs \u2197');
    a.href = ref; a.target = '_blank'; a.rel = 'noopener noreferrer';
    meta.append(a);
  }

  const detail = $('cp-detail');
  detail.replaceChildren();
  const desc = (f.description || '').trim();
  if (desc && desc !== f.title.trim()) detail.append(el('p', null, desc));
  if (f.remediation) {
    const p = el('p', 'fix');
    p.append(el('strong', null, 'Fix. '), document.createTextNode(f.remediation));
    detail.append(p);
  }
  const tagsList = [...(f.cwe || []), ...(f.owasp || [])];
  if (tagsList.length) {
    const c = el('div', 'cwe');
    for (const t of tagsList) c.append(el('span', null, t));
    detail.append(c);
  }
  $('cp-accepted').hidden = !f.suppressed;
  $('btn-accept').hidden = !!f.suppressed;

  await showCode(f);
}

// hljs ships many languages; map by extension so highlighting matches the file.
const LANGS = {
  py: 'python', js: 'javascript', mjs: 'javascript', cjs: 'javascript',
  jsx: 'javascript', ts: 'typescript', tsx: 'typescript', java: 'java',
  go: 'go', rb: 'ruby', php: 'php', cs: 'csharp', c: 'c', h: 'c',
  cpp: 'cpp', cc: 'cpp', hpp: 'cpp', rs: 'rust', kt: 'kotlin',
  swift: 'swift', scala: 'scala', sh: 'bash', bash: 'bash',
  yml: 'yaml', yaml: 'yaml', json: 'json', xml: 'xml', html: 'xml',
  css: 'css', sql: 'sql', tf: 'hcl', dockerfile: 'dockerfile', md: 'markdown',
};

function languageFor(path) {
  const base = path.split('/').pop().toLowerCase();
  if (base.startsWith('dockerfile')) return 'dockerfile';
  const ext = base.includes('.') ? base.split('.').pop() : '';
  return LANGS[ext] || null;
}

/**
 * The package a line-less finding is about: a dependency's `package`, or the
 * package a license finding names in its title.
 */
function packageOf(f) {
  if (f.package && f.package.name) return f.package.name;
  if (f.category === 'license') {
    const m = /^(.+?) is licensed /.exec(f.title || '');
    if (m) return m[1];
  }
  return null;
}

/**
 * The line of a manifest or lockfile that names `pkg`, so a dependency CVE
 * points at `Django==2.2.0` rather than at the whole of requirements.txt.
 * Matched as a whole word, case-insensitively, and the first occurrence wins.
 */
function lineNaming(lines, pkg) {
  const esc = pkg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  // `.` counts as part of a name on both sides: `lodash` is not `lodash.merge`.
  const re = new RegExp(`(^|[^A-Za-z0-9_.-])${esc}($|[^A-Za-z0-9_.-])`, 'i');
  const i = lines.findIndex((l) => re.test(l));
  return i < 0 ? 0 : i + 1;
}

async function showCode(f) {
  const box = $('cp-code');
  const fileLabel = $('cp-file');
  const code = $('code');

  // Inside a container image, not in the source tree: nothing to open.
  const inTree = f.file && !f.file.startsWith('image:');
  if (!inTree) {
    box.hidden = false;
    fileLabel.textContent = f.file || 'reported context';
    code.replaceChildren();
    if (f.snippet) {
      renderLines(code, f.snippet.split('\n'), 0, 1, languageFor(f.file || ''));
    } else {
      code.append(el('div', 'n', ''), el('div', 'l',
        f.file ? 'This is inside the scanned image, not the source tree.' : 'The engine gave no location.'));
    }
    return;
  }

  box.hidden = false;
  fileLabel.textContent = f.line > 0 ? `${f.file}:${f.line}` : f.file;
  code.replaceChildren();
  code.append(el('div', 'n', ''), el('div', 'l', 'Loading\u2026'));

  let data;
  try {
    data = await api(`/api/scans/${encodeURIComponent(state.scanId)}/file?` +
      new URLSearchParams({ path: f.file }));
  } catch (e) {
    code.replaceChildren();
    // Falling back to the engine's snippet still shows the offending code.
    const where = f.line > 0 ? `${f.file}:${f.line}` : f.file;
    if (f.snippet) {
      fileLabel.textContent = `${where} \u2014 file unavailable, showing reported lines`;
      renderLines(code, f.snippet.split('\n'), 0, Math.max(1, f.line - 2), languageFor(f.file));
    } else {
      fileLabel.textContent = `${where} \u2014 file unavailable`;
      code.append(el('div', 'n', ''), el('div', 'l', e.message));
    }
    return;
  }
  if (state.selected !== f.fingerprint) return;

  // A finding with no line, on a manifest: point at the line naming the
  // package, and say that it was found rather than reported.
  let hitLine = f.line;
  const pkg = f.line > 0 ? null : packageOf(f);
  if (pkg) {
    hitLine = lineNaming(data.lines, pkg);
    if (hitLine > 0) fileLabel.textContent = `${f.file}:${hitLine} \u2014 the line naming ${pkg}`;
  }

  code.replaceChildren();
  renderLines(code, data.lines, hitLine, 1, languageFor(f.file),
    f.line > 0 ? (f.end_line || f.line) : hitLine);

  // Put the offending line a little below the top of the viewport rather than
  // flush against it, so its context is visible too.
  const hit = code.querySelector('.hit-n');
  if (hit) {
    const scroller = $('code-scroll');
    scroller.scrollTop = Math.max(0, hit.offsetTop - scroller.clientHeight / 3);
  }
}

/**
 * Renders numbered lines, marking the range a finding covers.
 * Each line is highlighted on its own: a construct spanning lines loses some
 * colour, but the grid can never be broken by an unclosed tag from hljs.
 */
function renderLines(into, lines, hitLine, firstNumber, lang, hitEnd) {
  const end = hitEnd || hitLine;
  const frag = document.createDocumentFragment();
  lines.forEach((text, i) => {
    const num = firstNumber + i;
    const isHit = hitLine > 0 && num >= hitLine && num <= end;
    const n = el('div', 'n' + (isHit ? ' hit-n' : ''), String(num));
    const l = el('div', 'l' + (isHit ? ' hit-l' : ''));
    let done = false;
    if (lang && window.hljs) {
      try {
        l.innerHTML = window.hljs.highlight(text, { language: lang, ignoreIllegals: true }).value;
        done = true;
      } catch { /* unknown language: fall through to plain text */ }
    }
    if (!done) l.textContent = text;
    frag.append(n, l);
  });
  into.append(frag);
}

function closeCode() {
  state.selected = null;
  $('codepane').hidden = true;
  $('workspace').classList.remove('with-code');
  for (const n of document.querySelectorAll('.finding')) n.classList.remove('is-sel');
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
  qTimer = setTimeout(renderFindings, 60);
});
for (const id of ['f-new', 'f-acc']) {
  $(id).addEventListener('change', () => { $('findings').dataset.sig = ''; renderFindings(); });
}
$('cp-close').addEventListener('click', closeCode);
document.addEventListener('keydown', (e) => {
  // Escape inside a dialog closes the dialog, not the pane behind it.
  if (e.key === 'Escape' && !$('codepane').hidden && !document.querySelector('dialog[open]')) {
    closeCode();
  }
});

// ------------------------------------------------------- keyboard, copy --

/** Moves the selection to the next (or previous) finding in the list. */
function stepFinding(dir) {
  const rows = [...document.querySelectorAll('#findings .finding')];
  if (!rows.length) return;
  const at = rows.findIndex((r) => r.dataset.fp === state.selected);
  const next = rows[at < 0 ? 0 : Math.max(0, Math.min(rows.length - 1, at + dir))];
  fire(select(next.dataset.fp), 'selecting a finding');
  next.scrollIntoView({ block: 'nearest' });
  next.querySelector('.f-row')?.focus({ preventScroll: true });
}

document.addEventListener('keydown', (e) => {
  if (e.metaKey || e.ctrlKey || e.altKey) return;
  const t = e.target;
  const typing = t instanceof HTMLElement && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName));
  if (typing || document.querySelector('dialog[open]') || $('page-project').hidden) return;
  if ($('tab-findings').hidden) return;
  if (e.key === 'j') { e.preventDefault(); stepFinding(1); }
  else if (e.key === 'k') { e.preventDefault(); stepFinding(-1); }
  else if (e.key === '/') { e.preventDefault(); $('q').focus(); $('q').select(); }
});

/** Copies `text`, and says so on the button for a moment. */
async function copyFrom(btn, text) {
  const was = btn.textContent;
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copied';
  } catch {
    btn.textContent = 'Copy failed';
  }
  setTimeout(() => { btn.textContent = was; }, 1400);
}

$('btn-copy-path').addEventListener('click', () => {
  const f = state.findings.find((x) => x.fingerprint === state.selected);
  if (f) fire(copyFrom($('btn-copy-path'), f.line > 0 ? `${f.file}:${f.line}` : f.file), 'copying the path');
});
$('btn-copy-link').addEventListener('click', () => {
  const f = state.findings.find((x) => x.fingerprint === state.selected);
  if (!f) return;
  // The link never carries the access token: whoever opens it signs in with
  // their own link from `opensast serve`.
  const url = `${location.origin}${location.pathname}#/scan/${encodeURIComponent(state.scanId)}/${encodeURIComponent(f.fingerprint)}`;
  fire(copyFrom($('btn-copy-link'), url), 'copying the link');
});

// --------------------------------------------------------- accept finding --
//
// Builds the .opensast-ignore line for the selected finding. Nothing is written
// to the repository: accepting risk is a change someone should review, so the
// dashboard hands over the line and the commit stays with the person.

/** One line for .opensast-ignore, in the syntax suppress.rs parses. */
function ignoreLine(f, scope, why, expires) {
  const pattern = scope === 'rule' ? `rule:${f.rule_id}`
    : scope === 'path' ? `path:${f.file}`
    : `fingerprint:${f.fingerprint}`;
  // A newline would start a second, unintended rule; `#` is already the
  // comment marker, so anything after it is safe as prose.
  const reason = (why || '').replace(/[\r\n]+/g, ' ').trim();
  let line = pattern;
  if (/^\d{4}-\d{2}-\d{2}$/.test(expires || '')) line += ` expires:${expires}`;
  if (reason) line += `  # ${reason}`;
  return line;
}

function isoDate(d) {
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

function refreshAcceptLine() {
  const f = state.findings.find((x) => x.fingerprint === state.selected);
  if (!f) return;
  $('accept-line').textContent = ignoreLine(
    f, $('sel-accept-scope').value, $('in-accept-why').value, $('in-accept-expires').value);
  $('accept-copied').hidden = true;
}

$('btn-accept').addEventListener('click', () => {
  const f = state.findings.find((x) => x.fingerprint === state.selected);
  if (!f) return;
  // A path rule for a finding with no file would accept everything.
  $('sel-accept-scope').querySelector('option[value="path"]').disabled = !f.file;
  $('sel-accept-scope').value = 'fingerprint';
  $('in-accept-why').value = '';
  // Ninety days by default: long enough to fix, short enough to be revisited.
  const due = new Date();
  due.setDate(due.getDate() + 90);
  $('in-accept-expires').min = isoDate(new Date());
  $('in-accept-expires').value = isoDate(due);
  refreshAcceptLine();
  $('accept-dlg').showModal();
  $('in-accept-why').focus();
});
for (const id of ['sel-accept-scope', 'in-accept-why', 'in-accept-expires']) {
  $(id).addEventListener('input', refreshAcceptLine);
  $(id).addEventListener('change', refreshAcceptLine);
}
// Enter in the reason field would submit the form and close the dialog
// before anything was copied.
$('accept-form').addEventListener('submit', (e) => e.preventDefault());
$('btn-accept-copy').addEventListener('click', async () => {
  const text = $('accept-line').textContent;
  try {
    await navigator.clipboard.writeText(text);
    $('accept-copied').hidden = false;
  } catch {
    // No clipboard permission: select the line so a manual copy is one keystroke.
    const r = document.createRange();
    r.selectNodeContents($('accept-line'));
    const sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(r);
  }
});
$('btn-accept-close').addEventListener('click', () => $('accept-dlg').close());
$('btn-welcome-add').addEventListener('click', () => go('#/add'));

// ------------------------------------------------------------ add codebase --
//
// The markup for this form, and the `/api/codebases` endpoint behind it, both
// shipped in 0.1.0. Nothing ever joined them: #btn-add had no handler, the
// source-type toggle had none either, and the form had no submit listener, so
// "Add and scan" did nothing from any route. #btn-welcome-add was wired, which
// is why it went unnoticed — the welcome page is only shown while no scans
// exist, so the working entry point disappears as soon as you have one, leaving
// the dead one in the rail.

$('btn-add').addEventListener('click', () => go('#/add'));
$('btn-add-cancel').addEventListener('click', () => go('#/overview'));

/// Which of the two source fields is in play. The buttons only looked selected.
function setAddMode(mode) {
  for (const b of document.querySelectorAll('#page-add .seg-btn')) {
    b.classList.toggle('is-on', b.dataset.mode === mode);
    b.setAttribute('aria-pressed', String(b.dataset.mode === mode));
  }
  $('fld-url').hidden = mode !== 'url';
  $('fld-path').hidden = mode !== 'path';
  $('add-form').dataset.mode = mode;
  $('add-err').hidden = true;
}

for (const b of document.querySelectorAll('#page-add .seg-btn')) {
  b.addEventListener('click', () => setAddMode(b.dataset.mode));
}

$('add-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const err = $('add-err');
  const btn = $('btn-add-go');
  err.hidden = true;

  const mode = $('add-form').dataset.mode || 'url';
  const url = $('in-url').value.trim();
  const path = $('in-path').value.trim();
  const project = $('in-project').value.trim();

  if (mode === 'url' && !url) { err.textContent = 'Give a repository URL.'; err.hidden = false; return; }
  if (mode === 'path' && !path) { err.textContent = 'Give a folder on this machine.'; err.hidden = false; return; }

  btn.disabled = true;
  const was = btn.textContent;
  btn.textContent = 'Adding…';
  try {
    const body = { scan: true };
    if (mode === 'url') body.url = url; else body.path = path;
    if (project) body.project = project;

    const r = await api('/api/codebases', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });

    $('in-url').value = '';
    $('in-path').value = '';
    $('in-project').value = '';
    await Promise.all([refreshScans(), refreshProjects()]);
    // Straight to the scan, so the clone and the analysis are watched in the
    // same log stream rather than leaving the user on an empty form.
    if (r && r.scan_id) go(`#/scan/${encodeURIComponent(r.scan_id)}`);
    else if (r && r.key) go(`#/project/${encodeURIComponent(r.key)}`);
    else go('#/scans');
  } catch (e) {
    err.textContent = e.message;
    err.hidden = false;
  } finally {
    btn.disabled = false;
    btn.textContent = was;
  }
});

/**
 * `opensast serve` prints a link ending in `#token=…`. The fragment never
 * reaches the server, so the token is not in any request line or log; here it
 * is traded once for an HttpOnly session cookie, which plain links such as the
 * report downloads then carry. It is removed from the address bar first, so it
 * is not left in history or handed to the hash router.
 */
async function openSession() {
  const m = /(?:^#|&)token=([A-Za-z0-9_-]{16,128})(?:&|$)/.exec(location.hash);
  if (!m) return;
  // Keep any route beside it: `#/scan/abc&token=…` opens that scan.
  const rest = location.hash.replace(/(^#|&)token=[A-Za-z0-9_-]+/, '$1').replace(/^#&/, '#').replace(/&$/, '');
  history.replaceState(null, '', location.pathname + location.search + (rest === '#' ? '' : rest));
  const res = await fetch('/api/session', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token: m[1] }),
  });
  if (!res.ok) $('auth-banner').hidden = false;
}

fire(
  (async function boot() {
    await openSession();
    initTheme();
    setTab('findings');
    await Promise.all([refreshAuth(), refreshImages(), refreshScans()]);
    await route();
    // Wrapped too: an unhandled rejection in the periodic refresh used to kill
    // the interval silently, leaving the dashboard frozen on stale data.
    setInterval(() => fire(refreshImages(), 'refreshing images'), 30000);
  })(),
  'starting the dashboard'
);
