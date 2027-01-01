/* Cyber Risk Checkup assessor portal.
   Runs entirely in the browser. Rules and assessments live in the private data repo
   (rules/rules.json, assessments/*.json) and are reached with a fine-grained token.
   Every change is also kept on this device, so work is never lost if GitHub is unreachable. */
(() => {
'use strict';
const $ = s => document.querySelector(s);
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const LS = {
  get(k, d) { try { const v = localStorage.getItem('crc.' + k); return v == null ? d : JSON.parse(v); } catch (e) { return d; } },
  set(k, v) { localStorage.setItem('crc.' + k, JSON.stringify(v)); },
  del(k) { localStorage.removeItem('crc.' + k); }
};
const AREAS = ['Govern','Identify','Protect','Detect','Respond','Recover','AI risks'];
const SESSIONS = ['1 Pre-work','2 Documents','3 Owner interview','4 Finance interview','5 Screen share'];
const WPTS = {Critical:5, High:3, Normal:1};
const EFF = ['S','M','L'];
const LOSS = ['Money loss','Account takeover','Ransomware or outage','Data exposure','Detection and response','Governance'];
const EV = ['Collected','Told only','Not collected'];   // 'Collected' = you saw the proof yourself (was 'Verified')
const today = () => new Date().toISOString().slice(0,10);
const fmtTime = iso => iso ? new Date(iso).toLocaleString(undefined,{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'}) : '';
const pct = x => x == null ? '' : Math.round(x*100) + '%';
const pct1 = x => x == null ? '' : (Math.round(x*1000)/10).toFixed(1) + '%';   // scorecard: one decimal so a single rating change is visible

let RULES = LS.get('rules', null);
let CONN = LS.get('conn', null);              // {owner, repo, token}
let INDEX = LS.get('index', {});              // id -> {client, updatedAt, status, sha, dirty, file, progress}
let A = null;                                  // open assessment
let tab = 'intake';
let pushTimer = null, syncing = false, lastErr = '';

/* ---------- GitHub ---------- */
const b64e = s => { const u = new TextEncoder().encode(s); let b = ''; for (let i = 0; i < u.length; i += 0x8000) b += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(b); };
const b64d = b => new TextDecoder().decode(Uint8Array.from(atob(b.replace(/\s/g,'')), c => c.charCodeAt(0)));
async function gh(path, opt = {}) {
  if (!CONN || !CONN.token) throw new Error('Not connected');
  const url = `https://api.github.com/repos/${encodeURIComponent(CONN.owner)}/${encodeURIComponent(CONN.repo)}` + (path ? '/' + path : '');
  let r;
  try { r = await fetch(url, {
    method: opt.method || 'GET', cache: 'no-store', keepalive: !!opt.keepalive,
    headers: Object.assign({Accept:'application/vnd.github+json', Authorization:'Bearer ' + CONN.token, 'X-GitHub-Api-Version':'2022-11-28'}, opt.body ? {'Content-Type':'application/json'} : {}),
    body: opt.body ? JSON.stringify(opt.body) : undefined
  }); } catch (e) { throw new Error('Could not reach GitHub. Check your internet connection and try again.'); }
  if (r.status === 404 && !opt.body) return null;
  if (!r.ok) { const j = await r.json().catch(() => ({})); const e = new Error(j.message || ('GitHub error ' + r.status)); e.status = r.status; throw e; }
  return r.status === 204 ? {} : r.json();
}
async function ghGet(file) {
  const j = await gh('contents/' + file.split('/').map(encodeURIComponent).join('/'));
  if (!j) return null;
  let text;
  if (j.content) text = b64d(j.content);
  else { const blob = await gh('git/blobs/' + j.sha); text = b64d(blob.content); }
  return {sha: j.sha, text};
}
async function ghPut(file, text, sha, message, keepalive) {
  const j = await gh('contents/' + file, {method:'PUT', keepalive, body: Object.assign({message, content: b64e(text)}, sha ? {sha} : {})});
  return j.content.sha;
}
async function ghDelete(file, sha, message) { return gh('contents/' + file, {method:'DELETE', body:{message, sha}}); }

/* ---------- Local store ---------- */
const saveIndex = () => LS.set('index', INDEX);
const loadLocal = id => LS.get('a.' + id, null);
function summary(a) {
  const c = compute(a);
  return {client: a.client, updatedAt: a.updatedAt, status: a.status, progress: c.progress, tier: c.tier, rating: c.overall.rating};
}
function storeLocal(a, dirty) {
  reloadIndex();
  LS.set('a.' + a.id, a);
  const prev = INDEX[a.id] || {};
  INDEX[a.id] = Object.assign({}, prev, summary(a), {file: 'assessments/' + a.id + '.json', dirty: dirty ?? prev.dirty ?? true});
  saveIndex();
}
function touch() {
  if (!A) return;
  A.updatedAt = new Date().toISOString();
  storeLocal(A, true);
  setSaveState();
  if (CONN && CONN.token) { clearTimeout(pushTimer); pushTimer = setTimeout(() => push(A.id), 15000); }
}

/* ---------- Sync ---------- */
// Pushes run one at a time so two saves never race each other (that caused false "conflicts").
let pushChain = Promise.resolve();
function push(id, keepalive) { pushChain = pushChain.then(() => pushNow(id, keepalive)).catch(() => {}); return pushChain; }
const reloadIndex = () => { INDEX = LS.get('index', {}); };   // another portal tab may have changed it
const newer = (x, y) => (x && x.updatedAt || '') > (y && y.updatedAt || '');
// Two copies differ: keep the one edited most recently, back up the other on this device.
function keepNewest(id, local, remote, remoteSha) {
  if (newer(remote, local) || !local) {
    if (local) LS.set('bak.' + id, local);
    LS.set('a.' + id, remote);
    INDEX[id] = Object.assign({}, INDEX[id] || {}, summary(remote), {file: 'assessments/' + id + '.json', sha: remoteSha, dirty: false, conflict: false, syncedAt: new Date().toISOString()});
    if (A && A.id === id) A = migrate(remote);
    return 'remote';
  }
  LS.set('bak.' + id, remote);
  INDEX[id] = Object.assign({}, INDEX[id] || {}, {sha: remoteSha, dirty: true, conflict: false});
  return 'local';
}
async function pushNow(id, keepalive) {
  if (!CONN || !CONN.token) return;
  reloadIndex();
  const a = loadLocal(id), ix = INDEX[id];
  if (!a || !ix || !ix.dirty) return;
  syncing = true; setSaveState();
  const put = sha => ghPut(ix.file, JSON.stringify(a, null, 1), sha, `${a.client}: update ${a.updatedAt.slice(0,16).replace('T',' ')}`, keepalive);
  try {
    let sha;
    try { sha = await put(ix.sha); }
    catch (e) {
      if (e.status !== 409 && e.status !== 422) throw e;
      // GitHub's copy changed since we last saw it: compare dates and keep the newest.
      const got = await ghGet(ix.file);
      if (!got) sha = await put(undefined);
      else if (keepNewest(id, a, JSON.parse(got.text), got.sha) === 'local') sha = await put(got.sha);
      else { saveIndex(); throw Object.assign(new Error(''), {handled: true}); }
    }
    reloadIndex();
    if ((loadLocal(id) || {}).updatedAt === a.updatedAt) INDEX[id].dirty = false;
    INDEX[id].sha = sha; INDEX[id].conflict = false; INDEX[id].syncedAt = new Date().toISOString(); saveIndex(); lastErr = '';
  } catch (e) {
    if (!e.handled) lastErr = e.message;
  }
  syncing = false; setSaveState();
}
async function pullAll() {
  if (!CONN || !CONN.token) return 'Not connected';
  await pushChain;
  const list = await gh('contents/assessments') || [];
  reloadIndex();
  const remote = {};
  for (const f of list) if (f.type === 'file' && f.name.endsWith('.json')) remote[f.name.slice(0, -5)] = f.sha;
  for (const [id, sha] of Object.entries(remote)) {
    const ix = INDEX[id];
    if (ix && ix.sha === sha) continue;
    const got = await ghGet('assessments/' + id + '.json');
    if (!got) continue;
    // Never let an older GitHub copy replace newer work on this device.
    keepNewest(id, loadLocal(id), JSON.parse(got.text), got.sha);
  }
  for (const [id, ix] of Object.entries(INDEX)) {
    if (!remote[id] && ix.sha && !ix.dirty) { ix.removedRemotely = true; }
  }
  saveIndex();
  for (const id of Object.keys(INDEX)) if (INDEX[id].dirty) await push(id);
  return '';
}
async function loadRulesRemote() {
  const got = await ghGet('rules/rules.json');
  if (!got) throw new Error('rules/rules.json was not found in the data repo.');
  const r = JSON.parse(got.text);
  if (!r.checklist || !r.fixes) throw new Error('rules.json is missing the checklist or fixes.');
  RULES = r; LS.set('rules', r);
}

/* ---------- Scoring (mirrors the workbook) ---------- */
function tierOf(a) {
  const n = parseInt(String((a.intake || {}).r4 || '').replace(/[^0-9]/g, ''), 10);
  return isNaN(n) ? '' : n <= 10 ? 'Small' : n <= 50 ? 'Medium' : 'Larger';
}
function compute(a) {
  const tier = tierOf(a);
  const rows = RULES.checklist.map(c => {
    const v = (a.checks || {})[c.id] || {};
    const inScope = !tier ? null : (c.appliesTo === 'All sizes' || tier !== 'Small');
    const open = inScope && (v.rating === 'Partial' || v.rating === 'Not met');
    const score = open ? WPTS[c.weight] * (v.rating === 'Not met' ? 2 : 1) : 0;
    return {c, v, inScope, score};
  });
  const areas = AREAS.map(name => {
    const rs = rows.filter(r => r.c.area === name && r.inScope);
    const cnt = k => rs.filter(r => r.v.rating === k).length;
    const met = cnt('Met'), part = cnt('Partial'), nm = cnt('Not met'), na = cnt('N/A');
    const unrated = rs.length - met - part - nm - na;
    const crit = rs.filter(r => r.v.rating === 'Not met' && r.c.weight === 'Critical').length;
    const scored = met + part + nm;
    const score = scored ? (2*met + part) / (2*scored) : null;
    const rating = score == null ? '' : (crit > 0 || score < .5) ? 'Red' : score < .8 ? 'Yellow' : 'Green';
    const open = rs.filter(r => r.score > 0).sort((x, y) => y.score - x.score);
    const top = open[0] ? open[0].c.gap : '', second = open[1] ? open[1].c.gap : '';
    const critRow = rs.find(r => r.v.rating === 'Not met' && r.c.weight === 'Critical');
    const critGap = critRow ? critRow.c.gap : '';
    let sentence = '';
    if (rating && scored) {
      if (rating === 'Green') sentence = top ? `${met} of ${scored} safeguards met. Remaining gap: ${top}` : `All ${scored} safeguards met.`;
      else if (rating === 'Yellow') sentence = `${met} of ${scored} safeguards met. Biggest gaps: ${top}${second ? ' ' + second : ''}`;
      else sentence = critGap ? `Red because: ${critGap} ${met} of ${scored} safeguards met.` : `Only ${met} of ${scored} safeguards met. Biggest gaps: ${top}${second ? ' ' + second : ''}`;
    }
    return {name, met, part, nm, na, unrated, crit, scored, score, rating, sentence, rows: rs};
  });
  const sum = k => areas.reduce((s, x) => s + x[k], 0);
  const oMet = sum('met'), oPart = sum('part'), oScored = sum('scored'), oCrit = sum('crit');
  const oScore = oScored ? (2*oMet + oPart) / (2*oScored) : null;
  const overall = {met: oMet, part: oPart, nm: sum('nm'), na: sum('na'), scored: oScored, crit: oCrit, score: oScore,
    rating: oScore == null ? '' : (oCrit > 0 || oScore < .5) ? 'Red' : oScore < .8 ? 'Yellow' : 'Green'};
  // Fix ranking
  let fx = RULES.fixes.map(f => {
    const open = rows.filter(r => r.c.fixId === f.id && r.score > 0);
    if (!open.length) return null;
    const fs = Math.max(...open.map(r => r.score)), tot = open.reduce((s, r) => s + r.score, 0);
    const key = fs*1e7 + tot*1e4 + (3 - (EFF.indexOf(f.effort) + 1))*100 + (6 - (LOSS.indexOf(f.lossType) + 1))*10 - parseInt(f.id.slice(1), 10)/100;
    return {f, open, fs, tot, key};
  }).filter(Boolean);
  fx.forEach(x => x.first = fx.filter(y => y.key > x.key).length + 1);
  fx.forEach(x => {
    const dep = x.f.dependsOn && fx.find(y => y.f.id === x.f.dependsOn);
    x.pos = dep && x.first < dep.first ? dep.first + .5 : x.first;
  });
  fx.forEach(x => x.rank = fx.filter(y => y.pos < x.pos).length + 1);
  fx.sort((x, y) => x.rank - y.rank);
  fx.forEach(x => {
    x.effort = tier === 'Larger' ? (x.f.effort === 'S' ? 'M' : 'L') : x.f.effort;
    x.target = x.rank <= 3 ? '30 days' : x.rank <= 7 ? '60 days' : x.rank <= 10 ? '90 days' : 'Next 6 months';
    x.detail = x.open.concat(rows.filter(r => r.c.fixId === x.f.id && r.score === 0)).map(r => (r.v.detail || '').trim()).filter(Boolean).join('; ');
  });
  // Completeness check (Scorecard D1:E9)
  const ins = rows.filter(r => r.inScope);
  const intakeMissing = RULES.intake.filter(f => !f.optional && !String((a.intake || {})[f.key] || '').trim()).map(f => f.label).concat(RULES.documents.filter(d => !(a.docs || {})[d.key]).map(d => 'Document status: ' + d.doc.split(':')[0]));
  const intakeBlank = intakeMissing.length;
  const comp = [
    ['Rows without a rating', ins.filter(r => !r.v.rating).length],
    ['Rows without evidence status', ins.filter(r => !r.v.evStatus).length],
    ['Rows without evidence', ins.filter(r => !hasEvidence(r)).length],
    ['Open safeguards without a Fix ID', rows.filter(r => r.score > 0 && !r.c.fixId).length],
    ['Met without collected evidence', ins.filter(r => r.v.rating === 'Met' && (r.c.method === 'Tech check' || r.c.method === 'Document') && r.v.evStatus !== 'Collected').length],
    ['N/A used where not allowed', ins.filter(r => r.v.rating === 'N/A' && !RULES.naAllowed.includes(r.c.id)).length],
    ['Out-of-scope rows that were rated', rows.filter(r => r.inScope === false && r.v.rating).length],
    ['Intake answers or document statuses missing', intakeBlank]
  ];
  const working = rows.filter(r => r.inScope && r.v.rating === 'Met' && (r.c.weight === 'Critical' || r.c.weight === 'High')).map(r => r.c.check);
  const cantVerify = rows.filter(r => r.inScope && (r.v.rating === 'Partial' || r.v.rating === 'Not met') && (r.v.evStatus === 'Told only' || r.v.evStatus === 'Not collected'));
  const rated = ins.filter(r => r.v.rating).length;
  return {tier, rows, areas, overall, fixes: fx, comp, intakeMissing, compOk: tier && comp.every(x => x[1] === 0), working, cantVerify,
    progress: ins.length ? rated / ins.length : 0, rated, inScopeCount: ins.length};
}

/* ---------- Shell ---------- */
function setConn() {
  const el = $('#conn');
  if (CONN && CONN.token) { el.className = 'conn ok'; el.textContent = `GitHub: ${CONN.owner}/${CONN.repo}`; }
  else { el.className = 'conn off'; el.textContent = 'This device only (not connected)'; }
}
function setSaveState() {
  const el = $('#saveState'); if (!el || !A) return;
  const ix = INDEX[A.id] || {};
  let t = 'Saved on this device ' + fmtTime(A.updatedAt) + '. ';
  if (!CONN || !CONN.token) t += 'Not connected to GitHub: use Save to file for a backup.';
  else if (syncing) t += 'Syncing to GitHub…';
  else if (lastErr) t += 'GitHub sync failed: ' + lastErr;
  else if (ix.dirty) t += 'Will sync to GitHub shortly.';
  else t += 'Synced to GitHub ' + fmtTime(ix.syncedAt) + '.';
  el.textContent = t;
}
function route() {
  const h = location.hash.slice(1);
  if (!RULES) return renderNoRules();
  if (h.startsWith('a/')) {
    const [, id, t] = h.split('/');
    const a = loadLocal(id);
    if (!a) { location.hash = ''; return; }
    if (!A || A.id !== id || (A.updatedAt || '') < (a.updatedAt || '')) { A = migrate(a); }
    tab = t || tab || 'intake';
    return renderAssessment();
  }
  A = null;
  renderList();
}
addEventListener('hashchange', route);
addEventListener('storage', e => {
  if (!e.key || !A || e.key !== 'crc.a.' + A.id || !e.newValue) return;
  A = JSON.parse(e.newValue); renderAssessment();
});
addEventListener('focus', () => { if (A && (tab === 'score' || tab === 'report')) { const a = loadLocal(A.id); if (a && a.updatedAt > A.updatedAt) A = a; renderAssessment(); } });
addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden' && A && INDEX[A.id] && INDEX[A.id].dirty) { clearTimeout(pushTimer); const s = JSON.stringify(loadLocal(A.id)); push(A.id, s.length < 60000); } });

function renderNoRules() {
  $('#app').innerHTML = `<div class="card"><h1>Welcome</h1>
  <p>The portal needs the checklist rules before you can start. Connect to your private data repo, or open the rules file if you're working offline.</p>
  <div class="row"><button class="b" id="goConn">Connect to GitHub</button></div></div>`;
  $('#goConn').onclick = () => $('#settings').showModal();
}

/* ---------- List ---------- */
function renderList() {
  for (const id of Object.keys(INDEX)) { const a = loadLocal(id); if (a) Object.assign(INDEX[id], summary(a)); }
  saveIndex();
  const ids = Object.keys(INDEX).sort((x, y) => (INDEX[y].updatedAt || '').localeCompare(INDEX[x].updatedAt || ''));
  const conn = CONN && CONN.token;
  $('#app').innerHTML = `
  <div class="ahead"><h1>My assessments</h1><span class="muted">Rules: ${esc(RULES.version)}</span></div>
  <div class="card">
    <form id="newForm" class="row" autocomplete="off">
      <label style="flex:1 1 260px;margin:0">New assessment: client name<input name="client" required placeholder="e.g. Maple Street Dental"></label>
      <button class="b" style="align-self:end">Start</button>
    </form>
    <div class="row">
      <label class="b ghost small file">Load file<input type="file" id="loadFile" accept=".json,application/json" hidden></label>
      ${conn ? '<button class="b ghost small" id="syncBtn">Sync with GitHub</button>' : ''}
      <span class="muted" id="listMsg" role="status"></span>
    </div>
  </div>
  ${ids.length ? `<div class="scroll"><table class="list"><thead><tr><th>Client</th><th>Size</th><th>Progress</th><th>Rating</th><th>Status</th><th>Last change</th><th></th></tr></thead><tbody>
  ${ids.map(id => { const x = INDEX[id]; return `<tr>
    <td><a href="#a/${esc(id)}/intake"><b>${esc(x.client)}</b></a>${x.removedRemotely ? '<br><small class="nz">Deleted on GitHub</small>' : ''}${x.conflict ? '<br><small class="nz">Sync conflict</small>' : ''}</td>
    <td>${esc(x.tier || '–')}</td>
    <td><div class="prog"><i style="width:${Math.round((x.progress || 0)*100)}%"></i></div><small>${pct(x.progress || 0)} rated</small></td>
    <td>${x.rating ? `<span class="pill ${x.rating}">${x.rating}</span>` : '–'}</td>
    <td>${x.status === 'Final' ? '<span class="pill final">Final</span>' : 'In progress'}</td>
    <td>${esc(fmtTime(x.updatedAt))}<br><small class="muted">${x.dirty ? (conn ? 'Not yet synced' : 'This device only') : 'Synced'}</small></td>
    <td><div class="actions"><a class="b small" href="#a/${esc(id)}/intake">Open</a><button class="b ghost small" data-file="${esc(id)}">Save to file</button><button class="b ghost small" data-del="${esc(id)}">Delete</button></div></td>
  </tr>`; }).join('')}</tbody></table></div>` : '<p class="muted">No assessments yet. Start one above.</p>'}
  <p class="muted" style="margin-top:20px">Work is saved on this device as you type${conn ? ' and synced to the private GitHub repo a few seconds later' : ''}. Use Save to file for a copy you can keep in OneDrive and open anywhere with Load file.</p>`;
  $('#newForm').onsubmit = e => { e.preventDefault(); const c = e.target.client.value.trim(); if (c) newAssessment(c); };
  $('#loadFile').onchange = e => loadFile(e.target.files[0]);
  if ($('#syncBtn')) $('#syncBtn').onclick = async () => { $('#listMsg').textContent = 'Syncing…'; try { await pullAll(); renderList(); $('#listMsg').textContent = 'Up to date with GitHub.'; } catch (err) { $('#listMsg').textContent = 'Sync failed: ' + err.message; } };
  document.querySelectorAll('[data-file]').forEach(b => b.onclick = () => saveFile(loadLocal(b.dataset.file)));
  document.querySelectorAll('[data-del]').forEach(b => b.onclick = async () => {
    const id = b.dataset.del, x = INDEX[id];
    if (b.dataset.arm !== '1') { b.dataset.arm = '1'; b.textContent = 'Tap again to delete'; return; }
    if (!confirm(`Delete "${x.client}" and its screenshots from this device${conn && x.sha ? ' and from the GitHub repo' : ''}?\n\nIf it was on GitHub, it can still be recovered from the repo's history.`)) { b.dataset.arm = ''; b.textContent = 'Delete'; return; }
    try {
      if (conn) { const a = loadLocal(id) || {checks: {}}; for (const v of Object.values(a.checks || {})) for (const f of (v.files || [])) { try { await ghDelete(f.path, f.sha, `${x.client}: delete evidence ${f.name}`); } catch (err) { if (err.status !== 404) throw err; } } }
      if (conn && x.sha && !x.removedRemotely) await ghDelete(x.file, x.sha, `${x.client}: delete assessment`);
    }
    catch (err) { alert('GitHub delete failed: ' + err.message); return; }
    LS.del('a.' + id); delete INDEX[id]; saveIndex(); renderList();
  });
}
function newAssessment(client) {
  const slug = client.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || 'client';
  const id = `${slug}-${today().replace(/-/g, '')}-${Math.random().toString(36).slice(2, 6)}`;
  const a = {schema: 1, id, client, status: 'In progress', createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
    rulesVersion: RULES.version, intake: {r3: client, r20: 'Brian Collentine'}, docs: {}, checks: {}};
  storeLocal(a, true);
  if (CONN && CONN.token) push(id);
  location.hash = `a/${id}/intake`;
}
function saveFile(a) {
  const blob = new Blob([JSON.stringify(a, null, 1)], {type: 'application/json'});
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = `${a.client.replace(/[\\/:*?"<>|]+/g, '')} Checkup ${today()}.json`;
  document.body.appendChild(link); link.click(); link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 2000);
}
async function loadFile(f) {
  if (!f) return;
  try {
    const a = JSON.parse(await f.text());
    if (!a || a.schema !== 1 || !a.id || !a.checks) throw new Error('This is not a Checkup assessment file.');
    const cur = loadLocal(a.id);
    if (cur && !confirm(`"${a.client}" is already on this device (last change ${fmtTime(cur.updatedAt)}).\nThe file was last changed ${fmtTime(a.updatedAt)}.\n\nReplace this device's copy with the file?`)) return;
    storeLocal(a, true);
    if (CONN && CONN.token) push(a.id);
    location.hash = `a/${a.id}/intake`;
  } catch (e) { alert('Could not open that file: ' + e.message); }
}

/* ---------- Assessment ---------- */
function migrate(a) {
  const i = a.intake = a.intake || {};
  const move = (from, to) => { if (i[from] && !i[to]) i[to] = i[from]; delete i[from]; };
  move('r5', 'r5n'); move('r6', 'r6a'); move('r16', 'r16i');
  for (const v of Object.values(a.checks || {})) if (v && v.evStatus === 'Verified') v.evStatus = 'Collected';
  return a;
}
const extraText = (c, v) => (c.fields || []).map(f => (v.extra || {})[f.key] ? `${f.label}: ${v.extra[f.key]}` : '').filter(Boolean);
const hasEvidence = r => !!String(r.v.evidence || '').trim() || extraText(r.c, r.v).length > 0 || (r.v.files || []).length > 0;
function renderAssessment() {
  const c = compute(A);
  const sess = s => { const rs = c.rows.filter(r => r.c.session === s && r.inScope !== false); return `${rs.filter(r => r.v.rating).length}/${rs.length}`; };
  const tabs = [['intake', 'Intake'], ...SESSIONS.map((s, i) => ['s' + (i + 1), s.replace(/^\d /, (i + 1) + '. '), sess(s)]), ['all', 'All safeguards'], ['fixes', 'Fix library'], ['score', 'Scorecard'], ['summary', 'Summary'], ['report', 'Report']];
  const frozen = A.status === 'Final';
  $('#app').innerHTML = `
  <div class="ahead noprint">
    <div><a href="#" class="muted">← My assessments</a><h1>${esc(A.client)} ${frozen ? '<span class="pill final">Final</span>' : ''}</h1>
    <span class="muted">${c.tier ? c.tier + ' tier' : 'Enter the staff count on Intake to set the size tier'} · ${c.rated} of ${c.inScopeCount || '–'} in-scope safeguards rated</span></div>
    <div class="row" style="margin:0">
      <button class="b ghost small" id="fileBtn">Save to file</button>
      <button class="b ghost small" id="xlsBtn">Export to Excel</button>
      ${c.rows.some(r => (r.v.files || []).length) ? '<button class="b ghost small" id="zipBtn">Download evidence</button>' : ''}
      ${CONN && CONN.token ? '<button class="b ghost small" id="pushBtn">Sync now</button>' : ''}
    </div>
  </div>
  <p class="save noprint" id="saveState"></p>
  <nav class="tabs noprint" role="tablist">${tabs.map(([k, l, n]) => `<button role="tab" aria-selected="${tab === k}" data-tab="${k}">${esc(l)}${n ? `<small>${n}</small>` : ''}</button>`).join('')}</nav>
  <div id="pane" class="${tab === 'report' || tab === 'summary' ? 'printable' : ''}"></div>`;
  document.querySelectorAll('[data-tab]').forEach(b => b.onclick = () => { const h = `a/${A.id}/${b.dataset.tab}`; if (location.hash.slice(1) === h) route(); else location.hash = h; });
  $('#fileBtn').onclick = () => saveFile(A);
  $('#xlsBtn').onclick = exportExcel;
  if ($('#zipBtn')) $('#zipBtn').onclick = downloadEvidence;
  if ($('#pushBtn')) $('#pushBtn').onclick = () => { clearTimeout(pushTimer); INDEX[A.id].dirty = true; push(A.id); };
  setSaveState();
  const pane = $('#pane');
  if (tab === 'intake') renderIntake(pane, c, frozen);
  else if (tab === 'score') renderScore(pane, c);
  else if (tab === 'all') renderAll(pane, c);
  else if (tab === 'fixes') renderFixes(pane, c);
  else if (tab === 'report') renderReport(pane, c);
  else if (tab === 'summary') renderSummary(pane, c);
  else renderSession(pane, c, SESSIONS[+tab.slice(1) - 1], frozen);
  document.getElementById('app').firstElementChild && window.scrollTo({top: 0});
  if (JUMP) { const id = JUMP; JUMP = null; setTimeout(() => { const el = document.getElementById((/^F\d/.test(id) ? 'fix-' : 'c-') + id); if (el) { el.scrollIntoView({block: 'center'}); el.classList.add('flash'); setTimeout(() => el.classList.remove('flash'), 1600); } }, 80); }
}
// Links to a check (data-jump) open its session tab and scroll to it; area links scroll within the report.
let JUMP = null;
document.addEventListener('click', e => {
  const ar = e.target.closest('[data-area]');
  if (ar) { e.preventDefault(); const el = document.getElementById(ar.getAttribute('href').slice(1)); if (el) el.scrollIntoView({block: 'start'}); return; }
  const j = e.target.closest('[data-jump]'); if (j) JUMP = j.dataset.jump;
  const fj = e.target.closest('[data-fix]'); if (fj) JUMP = fj.dataset.fix;
});
const fixById = id => (RULES.fixes || []).find(f => f.id === id);
const EFFORT_WORD = {S: 'Small', M: 'Medium', L: 'Large'};
function fixLink(id, withTitle) {
  const f = fixById(id); if (!id) return '';
  return `<a href="#a/${A.id}/fixes" data-fix="${esc(id)}" title="${esc(f ? f.title : '')}">${esc(id)}</a>${withTitle && f ? ` <span class="muted">${esc(f.title)}</span>` : ''}`;
}
function renderFixes(pane, c) {
  const byId = (x, y) => x.c.id.localeCompare(y.c.id, undefined, {numeric: true});
  const ranked = Object.fromEntries(c.fixes.map(x => [x.f.id, x]));
  const sess = r => SESSIONS.indexOf(r.c.session) + 1;
  const f0 = renderFixes.f || (renderFixes.f = {show: 'All fixes'});
  let list = RULES.fixes.slice();
  if (f0.show === 'Needed for this client (by rank)') list = c.fixes.map(x => x.f);
  pane.innerHTML = `<div class="card"><h2>Fix library</h2>
  <p class="muted">The ${RULES.fixes.length} fixes every report draws from. Each safeguard points to one fix; a fix is needed when any of its safeguards is Partial or Not met, and needed fixes are ranked (<a href="how-scoring-works.html#fixes" target="_blank" rel="noopener">how ranking works</a>). Effort is shown for this client's size${c.tier === 'Larger' ? ' (one size bigger for Larger)' : ''}.</p>
  <div class="row"><label style="display:inline-grid">Show<select id="fixShow">${['All fixes', 'Needed for this client (by rank)'].map(o => `<option ${f0.show === o ? 'selected' : ''}>${o}</option>`).join('')}</select></label>
  <span class="muted">${c.fixes.length} of ${RULES.fixes.length} needed for ${esc(A.client)}</span></div></div>
  ${list.map(f => {
    const x = ranked[f.id];
    const rows = c.rows.filter(r => r.c.fixId === f.id).sort(byId);
    const eff = x ? x.effort : f.effort;
    return `<article class="card fixcard ${x ? 'needed' : ''}" id="fix-${f.id}">
    <header class="row" style="margin:0 0 6px;justify-content:space-between"><h3 style="margin:0">${f.id} · ${esc(f.title)}</h3>
    ${x ? `<span class="pill ${x.rank <= 3 ? 'Red' : x.rank <= 10 ? 'Yellow' : ''}">Rank ${x.rank} · ${x.target}</span>` : '<span class="pill Green">Not needed</span>'}</header>
    <p class="muted" style="margin:0 0 8px">Effort: ${EFFORT_WORD[eff] || esc(eff)} · Cost: ${esc(f.cost)} · Who: ${esc(f.who)} · Prevents: ${esc(f.lossType)}${f.dependsOn ? ` · Comes after ${fixLink(f.dependsOn)}` : ''}</p>
    <details class="more"><summary>Steps</summary><ol>${(f.steps || []).map(s => `<li>${esc(s)}</li>`).join('')}</ol></details>
    <table class="mini"><thead><tr><th>Safeguard it closes</th><th>Weight</th><th>Rating</th><th>Gap score</th></tr></thead><tbody>
    ${rows.map(r => `<tr><td><a href="#a/${A.id}/s${sess(r)}" data-jump="${r.c.id}">${r.c.id}</a> ${esc(r.c.check)}</td><td><span class="pill ${r.c.weight}">${r.c.weight}</span></td><td>${r.inScope === false ? '<span class="muted">Not in scope</span>' : r.v.rating ? `<span class="pill r-${r.v.rating.replace(/\W/g, '')}">${esc(r.v.rating)}</span>` : '<span class="muted">Not rated</span>'}</td><td>${r.score || ''}</td></tr>`).join('')}
    </tbody></table>${x && x.detail ? `<p><b>Client-specific detail:</b> ${esc(x.detail)}</p>` : ''}</article>`;
  }).join('')}`;
  $('#fixShow').onchange = e => { f0.show = e.target.value; renderFixes(pane, c); };
}
/* ---------- Summary slide ("Posture at a glance") ---------- */
const AREA_PLAIN = {Govern: 'Leadership and planning', Identify: 'Knowing what you have', Protect: 'Protecting accounts and data',
  Detect: 'Spotting trouble early', Respond: 'Handling an incident', Recover: 'Backups and recovery', 'AI risks': 'AI-era scams and AI use'};
const RATING_COLOR = {Green: '#2a9d72', Yellow: '#d9a21b', Red: '#d4574f'};
function ring(score, after, color, size) {
  const r = size / 2 - 9, C = 2 * Math.PI * r, cx = size / 2;
  const arc = (v, extra) => `<circle cx="${cx}" cy="${cx}" r="${r}" fill="none" ${extra} stroke-dasharray="${(v * C).toFixed(1)} ${C.toFixed(1)}" transform="rotate(-90 ${cx} ${cx})"/>`;
  return `<svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" aria-hidden="true">
    <circle cx="${cx}" cy="${cx}" r="${r}" fill="none" stroke="#e6eef1" stroke-width="12"/>
    ${after != null && after > score + .001 ? arc(after, `stroke="${color}" stroke-opacity=".28" stroke-width="12"`) : ''}
    ${arc(score, `stroke="${color}" stroke-width="12" stroke-linecap="round"`)}
    <text x="${cx}" y="${cx + 7}" text-anchor="middle" font-family="Space Grotesk, sans-serif" font-size="${size / 4.6}" font-weight="700" fill="#06222e">${Math.round(score * 100)}%</text></svg>`;
}
function afterTop3(c) {
  // Same assessment with every safeguard the Top 3 fixes close marked Met.
  const ids = new Set(c.fixes.slice(0, 3).flatMap(x => x.open.map(r => r.c.id)));
  const b = JSON.parse(JSON.stringify(A));
  ids.forEach(id => { b.checks[id] = Object.assign({}, b.checks[id], {rating: 'Met'}); });
  return compute(b);
}
function summaryHeadline(c, client) {
  const o = c.overall, areas = c.areas.filter(a => a.rating);
  const good = areas.filter(a => a.rating === 'Green' || a.score >= .7).length;
  const pctIn = Math.round(o.met / o.scored * 100);
  if (o.rating === 'Green') return `${client} has strong protections in place. ${pctIn}% of safeguards are fully in place, with a few gaps left to tidy up.`;
  if (o.rating === 'Yellow') return `${client} has a solid foundation: ${pctIn}% of safeguards are fully in place. Three focused moves will close the most important gaps.`;
  if (o.crit > 0 && o.score >= .5) return `${client} has a solid foundation, with ${good} of ${areas.length} areas in good shape. ${o.crit === 1 ? 'One serious gap needs' : 'A few serious gaps need'} attention first, and closing ${o.crit === 1 ? 'it' : 'them'} is the fastest way to lift the overall rating.`;
  return `${client} has started building its protections. The three moves below will make the biggest difference, quickly.`;
}
function renderSummary(pane, c) {
  if (!c.overall.scored) { pane.innerHTML = '<p class="muted">Rate some safeguards to see the summary.</p>'; return; }
  const client = esc(A.client), o = c.overall;
  const aft = afterTop3(c), aftBy = Object.fromEntries(aft.areas.map(a => [a.name, a]));
  const showAfter = renderSummary.after !== false;
  const strongest = c.areas.filter(a => a.score != null).slice().sort((x, y) => y.score - x.score).slice(0, 3);
  const top3 = c.fixes.slice(0, 3);
  const date = A.intake.r19 || today();
  pane.innerHTML = `<div class="card noprint"><div class="row" style="margin:0">
    <label style="display:inline-flex;gap:6px;align-items:center;font-weight:400;margin:0"><input type="checkbox" id="sumAfter" style="width:auto" ${showAfter ? 'checked' : ''}> Show where they land after the first three moves</label>
    <button class="b ghost small" id="sumPrint">Print or save as PDF (landscape)</button>
    <span class="muted">One-page opening view for the readout. No IDs or counts of what's missing, by design.</span></div></div>
  <div id="report"><section class="slide">
    <header class="slide-head"><div><div class="eyebrow">Cyber Risk Checkup · ${esc(date)}</div><h1>${client}: posture at a glance</h1></div>
      <div class="badge"><small>Overall</small><span class="pill ${o.rating}">${o.rating}</span>${showAfter && aft.overall.rating !== o.rating ? `<small class="muted">${aft.overall.rating} after first three moves</small>` : ''}</div></header>
    <p class="headline">${summaryHeadline(c, client)}</p>
    <div class="rings">${c.areas.map(a => `<figure class="ringbox">${a.score == null ? '<div class="muted">Not rated</div>' : ring(a.score, showAfter ? aftBy[a.name].score : null, RATING_COLOR[a.rating] || '#6b8794', 112)}
      <figcaption><b>${esc(AREA_PLAIN[a.name] || a.name)}</b><span>${esc(a.name)}</span></figcaption></figure>`).join('')}</div>
    ${showAfter ? '<p class="legend"><span class="sw solid"></span> Today <span class="sw ghost"></span> After the first three moves</p>' : ''}
    <div class="cols">
      <div class="col good"><h2>What's working</h2><ul>${strongest.map(a => `<li><b>${esc(AREA_PLAIN[a.name] || a.name)}</b>: ${Math.round(a.met / a.scored * 100)}% of safeguards fully in place</li>`).join('')}</ul></div>
      <div class="col next"><h2>Next three moves</h2><ol>${top3.map(x => `<li>${esc(x.f.title)}</li>`).join('')}</ol></div>
    </div>
    <footer class="slide-foot">${o.met} of ${o.scored} safeguards fully in place, ${o.part} partly in place. Detail and the full plan follow in the report.</footer>
  </section></div>`;
  $('#sumAfter').onchange = e => { renderSummary.after = e.target.checked; renderSummary(pane, c); };
  $('#sumPrint').onclick = () => { const st = document.createElement('style'); st.textContent = '@page{size:landscape;margin:10mm}'; document.head.appendChild(st);
    const t = document.title; document.title = `${A.client} posture at a glance ${today()}`; print(); document.title = t; st.remove(); };
}
function renderAll(pane, c) {
  const byId = (x, y) => x.c.id.localeCompare(y.c.id, undefined, {numeric: true});
  const f = renderAll.f || (renderAll.f = {area: '', rating: '', q: '', sort: 'ID'});
  const WO = {Critical: 0, High: 1, Normal: 2};
  const order = f.sort === 'Weight (Critical first)' ? (x, y) => (WO[x.c.weight] - WO[y.c.weight]) || byId(x, y) : f.sort === 'Gap score (biggest first)' ? (x, y) => (y.score - x.score) || (WO[x.c.weight] - WO[y.c.weight]) || byId(x, y) : byId;
  const sel = (k, opts, label) => `<label style="display:inline-grid;margin-right:10px">${label}<select data-allf="${k}"><option value="">All</option>${opts.map(o => `<option ${f[k] === o ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select></label>`;
  const shown = c.rows.slice().sort(order).filter(r => (!f.area || r.c.area === f.area) && (!f.rating || (f.rating === 'Not rated' ? !r.v.rating && r.inScope !== false : f.rating === 'Not in scope' ? r.inScope === false : r.v.rating === f.rating))
    && (!f.q || (r.c.id + ' ' + r.c.check).toLowerCase().includes(f.q.toLowerCase())));
  const sess = r => SESSIONS.indexOf(r.c.session) + 1;
  pane.innerHTML = `<div class="card"><h2>All safeguards</h2><p class="muted">Every safeguard in one list. Sort by weight to see which rank highest; gap score = weight × gap (Critical 5, High 3, Normal 1; Not met ×2, Partial ×1) and drives the fix ranking. Read-only: click an ID to open the safeguard on its session tab and edit it there.</p>
  <div class="row" style="align-items:end">${sel('area', AREAS, 'Area')}${sel('rating', ['Met', 'Partial', 'Not met', 'N/A', 'Not rated', 'Not in scope'], 'Rating')}<label style="display:inline-grid;margin-right:10px">Sort by<select data-allf="sort">${['ID', 'Weight (Critical first)', 'Gap score (biggest first)'].map(o => `<option ${f.sort === o ? 'selected' : ''}>${o}</option>`).join('')}</select></label>
  <label style="display:inline-grid;min-width:220px">Search<input data-allf="q" value="${esc(f.q)}" placeholder="ID or words"></label><span class="muted">${shown.length} of ${c.rows.length} shown</span></div>
  <div class="scroll"><table class="all"><thead><tr><th>ID</th><th>Safeguard</th><th>Area</th><th>Session</th><th>Weight</th><th>Rating</th><th>Gap score</th><th>Evidence status</th><th>Evidence</th><th>Fix</th><th>Client-specific detail</th><th>Assessor notes</th><th>Files</th></tr></thead><tbody>
  ${shown.map(r => `<tr class="${r.inScope === false ? 'oos' : ''}"><td><a href="#a/${A.id}/s${sess(r)}" data-jump="${r.c.id}">${r.c.id}</a></td><td>${esc(r.c.check)}</td><td>${esc(r.c.area)}</td><td>${sess(r)}</td><td><span class="pill ${r.c.weight}">${r.c.weight}</span></td>
    <td>${r.inScope === false ? '<span class="muted">Not in scope</span>' : r.v.rating ? `<span class="pill r-${r.v.rating.replace(/\W/g, '')}">${esc(r.v.rating)}</span>` : '<span class="muted">Not rated</span>'}</td>
    <td>${r.score || ''}</td><td>${esc(r.v.evStatus || '')}</td><td>${esc(extraText(r.c, r.v).concat(r.v.evidence ? [r.v.evidence] : []).join('. '))}</td><td>${fixLink(r.c.fixId)}</td><td>${esc(r.v.detail || '')}</td><td>${esc(r.v.notes || '')}</td><td>${(r.v.files || []).length || ''}</td></tr>`).join('')}
  </tbody></table></div></div>`;
  pane.querySelectorAll('[data-allf]').forEach(el => {
    const go = () => { f[el.dataset.allf] = el.value; renderAll(pane, c); const n = pane.querySelector(`[data-allf="${el.dataset.allf}"]`); if (el.tagName === 'INPUT' && n) { n.focus(); n.setSelectionRange(n.value.length, n.value.length); } };
    el.addEventListener(el.tagName === 'INPUT' ? 'input' : 'change', go);
  });
}

function renderIntake(pane, c, frozen) {
  pane.innerHTML = `<fieldset ${frozen ? 'disabled' : ''}>
  <div class="card"><h2>Client intake</h2><p class="muted">Fill every answer before the first interview. Write "None" rather than leaving a blank. Enter the staff count first: it sets the size tier and which safeguards are in scope.</p>
  ${RULES.intake.map(f => `<label>${esc(f.label)} <small class="muted" style="font-weight:400">${esc(f.why)}</small>
    ${f.optional ? '' : ''}${f.key === 'r4' ? `<input data-in="${f.key}" inputmode="numeric" value="${esc(A.intake[f.key])}">` : `<input data-in="${f.key}" value="${esc(A.intake[f.key])}">`}</label>`).join('')}
  <p id="tierNote" class="note">${c.tier ? `Size tier: <b>${c.tier}</b> (Small 1 to 10, Medium 11 to 50, Larger 51+).${c.tier === 'Small' ? ' GV-05, GV-06, PR-15, RS-05 and RC-05 are not assessed. The owner or IT provider counts wherever a safeguard asks for a named person.' : ''}` : 'Size tier appears once the staff count is entered.'}</p>
  </div>
  <div class="card"><h2>Document request</h2><p class="muted">Send with the intake form; mark each one before the interview.</p>${RULES.docsNote ? `<p class="note">${esc(RULES.docsNote)}</p>` : ''}
  <div class="scroll"><table><thead><tr><th>Document</th><th>Used for</th><th>Status</th></tr></thead><tbody>
  ${RULES.documents.map(d => `<tr><td>${esc(d.doc)}</td><td>${esc(d.usedFor)}</td><td><select data-doc="${d.key}"><option value=""></option>${RULES.docStatuses.map(s => `<option ${A.docs[d.key] === s ? 'selected' : ''}>${esc(s)}</option>`).join('')}</select></td></tr>`).join('')}
  </tbody></table></div></div></fieldset>${prepCards()}`;
  pane.addEventListener('click', async e => {
    const b = e.target.closest('[data-prep]'); if (!b) return;
    const ta = pane.querySelector(`[data-preptext="${b.dataset.prep}"]`);
    try { await navigator.clipboard.writeText(ta.value); b.textContent = 'Copied'; } catch (err) { ta.focus(); ta.select(); b.textContent = 'Selected: press Ctrl+C'; }
    setTimeout(() => { b.textContent = 'Copy message'; }, 2500);
  });
  pane.addEventListener('input', e => {
    const k = e.target.dataset.in;
    if (k) { A.intake[k] = e.target.value; if (k === 'r3' && e.target.value.trim()) A.client = e.target.value.trim(); touch(); if (k === 'r4') { const t = tierOf(A); $('#tierNote').innerHTML = t ? `Size tier: <b>${t}</b>. Reopen a session tab to see which safeguards are in scope.` : 'Size tier appears once the staff count is entered.'; } }
  });
  pane.addEventListener('change', e => { const k = e.target.dataset.doc; if (k) { A.docs[k] = e.target.value; touch(); } });
}

/* ---------- Prep lists (one message per person, sent before the call) ---------- */
function prepText(p) {
  const name = String(A.intake[p.field] || '').trim(), dates = String(A.intake.r18 || '').trim();
  const lines = [`Hi${name && !/^(none|unsure|n\/a)$/i.test(name) ? ' ' + name.replace(/\s*\(.*\)\s*$/, '') : ''},`, '',
    `Here is what to have ready for your part of the ${A.client} Cyber Risk Checkup${dates ? ' (' + dates + ')' : ''}. Plan on about ${p.minutes} minutes. ${p.intro}`, '', 'Please have ready:', ...p.items.map(i => '- ' + i)];
  if (p.docs) lines.push('', 'Documents to send before the call. If you don\'t have one, just say so; that is a normal answer:', ...RULES.documents.map(d => '- ' + d.doc));
  return lines.concat('', 'Thank you,', String(A.intake.r20 || '').trim()).join('\n');
}
function prepCards() {
  if (!(RULES.prep || []).length) return '';
  return `<div class="card"><h2>Prep lists to send</h2><p class="muted">Send one message to each person about a week before the call, so nobody is asked for something they didn't expect. Names and dates fill in from Intake; reopen this tab after changing them. If one person has two roles, send both.</p>
  ${RULES.prep.map((p, i) => `<details class="more"><summary>${esc(p.who)}${A.intake[p.field] ? ': ' + esc(A.intake[p.field]) : ''} (${esc(p.session)}, about ${esc(p.minutes)} minutes)</summary>
  <textarea data-preptext="${i}" rows="16" readonly aria-label="Prep message for ${esc(p.who)}">${esc(prepText(p))}</textarea><div class="row"><button type="button" class="b small" data-prep="${i}">Copy message</button></div></details>`).join('')}</div>`;
}

function sizeRuleHits(rule, tier) { return tier && rule && !/^Same at every size/i.test(rule) && new RegExp('\\b' + tier + '\\b', 'i').test(rule); }
function techFor(id) { return RULES.techChecks.filter(t => t.items.split(/,\s*/).includes(id)); }
function docsFor(id) { return RULES.documents.filter(d => d.usedFor.split(/,\s*/).includes(id)); }

function checkCard(r, tier, frozen) {
  const {c, v} = r;
  const cls = r.inScope === false ? 'oos' : (v.rating || '').replace(/[ /]/g, '');
  const opts = ['Met', 'Partial', 'Not met'].concat(RULES.naAllowed.includes(c.id) ? ['N/A'] : []);
  const noPartial = /no partial/i.test(c.partialIf);
  const warns = [];
  if (r.inScope && v.rating === 'Met' && (c.method === 'Tech check' || c.method === 'Document') && v.evStatus !== 'Collected') warns.push(`${c.method} rows can be Met only with Evidence status Collected.`);
  if (r.inScope === false && v.rating) warns.push('Out of scope for this size tier but rated. Clear the rating.');
  if (r.inScope && v.rating === 'Partial' && noPartial) warns.push('This item has no Partial. Rate Met or Not met.');
  const docs = docsFor(c.id).map(d => `${d.doc}: <b>${esc(A.docs[d.key] || 'status not set')}</b>`);
  const tools = techFor(c.id);
  const hit = sizeRuleHits(c.sizeRule, tier);
  const open = !v.rating;
  return `<article class="chk ${cls}" id="c-${c.id}">
  <header><b>${c.id}</b><span class="t">${esc(c.check)}</span>
    <span class="pill ${c.weight}">${c.weight}</span><span class="pill">${esc(c.method)}</span>${r.score ? `<span class="pill">Gap score ${r.score}</span>` : ''}${c.fixId ? `<span class="pill fixpill">Fix ${fixLink(c.fixId)}</span>` : ''}</header>
  ${r.inScope === false ? `<p class="muted">Not assessed for ${tier} businesses.</p>` : ''}
  ${r.inScope === null ? '<p class="note">Enter the staff count on Intake to confirm this safeguard is in scope.</p>' : ''}
  <details class="more" ${open && r.inScope !== false ? 'open' : ''}><summary>Steps and rating rules</summary>
    <div class="steps"><b>Steps (do exactly this)</b>${esc(c.steps)}</div>
    <div class="rules"><div class="m"><b>Met if (all must be true)</b>${esc(c.metIf)}</div><div class="p"><b>Partial if</b>${esc(c.partialIf)}</div><div class="n"><b>Not met if</b>${esc(c.notMetIf)}</div></div>
    <p class="sizerule ${hit ? 'hit' : ''}"><b>Size rule:</b> ${esc(c.sizeRule)}${hit ? ` <b>(applies: ${tier})</b>` : ''}</p>
    <p class="sizerule"><b>Evidence to capture:</b> ${esc(c.evidenceToCapture)}</p>
    ${docs.length ? `<p class="sizerule"><b>Documents:</b> ${docs.join(' · ')}</p>` : ''}
    ${tools.length ? `<p class="sizerule"><b>Tools:</b> ${tools.map(t => t.links ? t.links.map(l => `<a href="${esc(l.url)}" target="_blank" rel="noopener">${esc(l.label)}</a>`).join(' · ') : t.url ? `<a href="${esc(t.url)}" target="_blank" rel="noopener">${esc(t.tool)}</a>` : esc(t.tool)).join(' · ')}</p>` : ''}
  </details>
  ${r.inScope === false && !v.rating ? '' : `<fieldset ${frozen ? 'disabled' : ''}>
  <div class="rate" role="group" aria-label="Rating for ${c.id}">${opts.map(o => `<button type="button" data-rate="${c.id}" data-v="${o}" aria-pressed="${v.rating === o}" ${o === 'Partial' && noPartial ? 'disabled title="No partial for this item"' : ''}>${o}</button>`).join('')}
    ${v.rating ? `<button type="button" data-rate="${c.id}" data-v="" class="clear" style="border-style:dashed">Clear</button>` : ''}</div>
  ${(c.fields || []).length ? `<div class="fill2">${c.fields.map(f => { const val = (v.extra || {})[f.key] || ''; const k = `${c.id}|x.${f.key}`;
    return `<label>${esc(f.label)}${f.type === 'select' ? `<select data-f="${k}"><option value=""></option>${f.options.map(o => `<option ${val === o ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select>` : `<input data-f="${k}" ${f.type === 'date' ? 'type="date"' : ''} value="${esc(val)}" placeholder="${esc(f.placeholder || '')}">`}</label>`; }).join('')}</div>` : ''}
  <div class="fill"><label>Evidence status <small class="muted" style="font-weight:400">Collected = you saw the proof yourself, whatever it shows</small><select data-f="${c.id}|evStatus"><option value=""></option>${EV.map(s => `<option ${v.evStatus === s ? 'selected' : ''}>${s}</option>`).join('')}</select></label>
    <label>Evidence (facts only) <small class="muted" style="font-weight:400">what you saw, read or were shown; shows in the report as "What we saw"</small>${(c.fields || []).length ? ' <small class="muted" style="font-weight:400">optional when the boxes above are filled</small>' : ''}<textarea data-f="${c.id}|evidence" rows="2">${esc(v.evidence)}</textarea></label></div>
  <div class="fill2"><label>Client-specific detail (goes in the report) <small class="muted" style="font-weight:400">only for Partial or Not met: the name, product or number the fix needs</small><input data-f="${c.id}|detail" value="${esc(v.detail)}" placeholder="e.g. Turn on DKIM for mainstreet.com in Microsoft 365"></label>
    <label>Assessor notes (never in the report) <small class="muted" style="font-weight:400">private reminders and follow-ups</small><input data-f="${c.id}|notes" value="${esc(v.notes)}"></label></div>
  </fieldset>`}
  ${r.inScope === false && !v.rating ? '' : filesBox(c.id, v, frozen)}
  <div class="w">${warns.map(w => `<p class="warn">${esc(w)}</p>`).join('')}</div>
  </article>`;
}
function filesBox(id, v, frozen) {
  const files = v.files || [];
  const conn = CONN && CONN.token;
  return `<div class="files" data-drop="${id}">
    <b>Screenshots and files</b>
    ${files.length ? `<ul>${files.map((f, i) => `<li><button type="button" class="linkish" data-view="${id}|${i}">${esc(f.name)}</button> <small class="muted">${Math.round((f.size || 0) / 1024)} KB${f.original && f.original !== f.name ? ' · ' + esc(f.original) : ''}</small>${frozen ? '' : ` <button type="button" class="linkish rm" data-rmfile="${id}|${i}">Remove</button>`}</li>`).join('')}</ul>` : ''}
    ${frozen ? '' : conn ? `<div class="row" style="margin:6px 0 0"><label class="b ghost small file">Add files<input type="file" multiple accept="image/*,.pdf" data-up="${id}" hidden></label><small class="muted">or click this box and paste (Ctrl+V), or drag files here</small><span class="upmsg muted" role="status"></span></div>`
      : '<p class="muted" style="margin:4px 0 0">Connect to GitHub (Connection, top right) to attach screenshots. They are stored in the private repo.</p>'}
  </div>`;
}
const blobToB64 = b => new Promise((ok, bad) => { const fr = new FileReader(); fr.onload = () => ok(String(fr.result).split(',')[1]); fr.onerror = () => bad(fr.error); fr.readAsDataURL(b); });
async function shrink(file) {
  const bmp = await createImageBitmap(file);
  const k = Math.min(1, 2400 / bmp.width);
  const cv = document.createElement('canvas'); cv.width = Math.round(bmp.width * k); cv.height = Math.round(bmp.height * k);
  cv.getContext('2d').drawImage(bmp, 0, 0, cv.width, cv.height);
  return new Promise(ok => cv.toBlob(ok, 'image/jpeg', 0.85));
}
async function uploadFiles(id, list) {
  if (!CONN || !CONN.token) { alert('Connect to GitHub first (Connection, top right). Screenshots are stored in the private repo.'); return; }
  if (A.status === 'Final') return;
  const v = A.checks[id] = A.checks[id] || {}; v.files = v.files || [];
  const msg = () => document.querySelector(`#c-${id} .upmsg`);
  for (const f of list) {
    try {
      let blob = f, ext = ((f.name || '').split('.').pop() || '').toLowerCase();
      if (!/^[a-z0-9]{2,5}$/.test(ext)) ext = (f.type.split('/')[1] || 'png').replace('jpeg', 'jpg');
      if (f.type.startsWith('image/') && f.size > 1500000) { blob = await shrink(f); ext = 'jpg'; }
      if (blob.size > 20e6) { alert(`${f.name} is too large (over 20 MB).`); continue; }
      const n = v.files.reduce((m, x) => Math.max(m, parseInt((x.name.match(/-(\d+)\./) || [])[1] || 0, 10)), 0) + 1;
      const name = `${id}-${n}.${ext}`, path = `evidence/${A.id}/${name}`;
      if (msg()) msg().textContent = `Uploading ${name}…`;
      const j = await gh('contents/' + path, {method: 'PUT', body: {message: `${A.client}: evidence ${name}`, content: await blobToB64(blob)}});
      v.files.push({name, path, sha: j.content.sha, size: blob.size, type: blob.type || f.type, original: f.name || '', addedAt: new Date().toISOString()});
      touch(); refreshCard(id);
    } catch (e) { alert('Upload failed: ' + e.message); if (msg()) msg().textContent = ''; }
  }
}
async function ghRaw(path) {
  const r = await fetch(`https://api.github.com/repos/${encodeURIComponent(CONN.owner)}/${encodeURIComponent(CONN.repo)}/contents/${path}`, {cache: 'no-store', headers: {Accept: 'application/vnd.github.raw', Authorization: 'Bearer ' + CONN.token, 'X-GitHub-Api-Version': '2022-11-28'}});
  if (!r.ok) throw new Error('Could not download ' + path.split('/').pop() + ' (' + r.status + ')');
  return r.blob();
}
let lastDrop = null;
document.addEventListener('paste', e => {
  if (!A || !lastDrop || !document.getElementById('c-' + lastDrop)) return;
  if (e.target.closest && e.target.closest('input,textarea')) { const files = [...(e.clipboardData || {}).files || []]; if (!files.length) return; }
  const files = [...((e.clipboardData || {}).files || [])].filter(f => f.type.startsWith('image/') || f.type === 'application/pdf');
  if (!files.length) return;
  e.preventDefault(); uploadFiles(lastDrop, files.map((f, i) => f.name && f.name !== 'image.png' ? f : new File([f], `pasted-${Date.now()}-${i}.png`, {type: f.type})));
});
function renderSession(pane, c, session, frozen) {
  const rs = c.rows.filter(r => r.c.session === session);
  let html = `<div class="card"><h2>${esc(session.replace(/^\d /, ''))}</h2><p class="muted">${sessionHint(session)}</p>${session[0] === '1' || !RULES.answerRule ? '' : `<p class="note"><b>One question at a time:</b> ask a numbered question, wait for the answer, then ask the next.</p><p class="note"><b>Which answer counts:</b> ${esc(RULES.answerRule)}</p>`}${c.tier === 'Small' && RULES.smallRule ? `<p class="note"><b>Small business:</b> ${esc(RULES.smallRule.replace(/^Small \(1 to 10 staff\): /, ''))} Safeguards with a lighter Small bar show "(applies: Small)".</p>` : ''}</div>`;
  let area = '';
  for (const r of rs) {
    if (r.c.area !== area) { area = r.c.area; html += `<h3 class="area-h">${esc(area)}</h3>`; }
    html += checkCard(r, c.tier, frozen);
  }
  html += `<div class="row"><button class="b ghost" id="nextTab">Next section →</button></div>`;
  pane.innerHTML = html;
  $('#nextTab').onclick = () => { const i = SESSIONS.indexOf(session); location.hash = `a/${A.id}/${i < 4 ? 's' + (i + 2) : 'score'}`; };
  pane.addEventListener('change', e => { const id = e.target.dataset && e.target.dataset.up; if (id) { uploadFiles(id, [...e.target.files]); e.target.value = ''; } });
  pane.addEventListener('pointerdown', e => { const card = e.target.closest('.chk'); document.querySelectorAll('.files.armed').forEach(x => x.classList.remove('armed')); if (card) { lastDrop = card.id.slice(2); const fb = card.querySelector('.files'); if (fb && e.target.closest('.files')) fb.classList.add('armed'); } });
  pane.addEventListener('dragover', e => { const d = e.target.closest('[data-drop]'); if (d) { e.preventDefault(); d.classList.add('armed'); } });
  pane.addEventListener('dragleave', e => { const d = e.target.closest('[data-drop]'); if (d) d.classList.remove('armed'); });
  pane.addEventListener('drop', e => { const d = e.target.closest('[data-drop]'); if (!d) return; e.preventDefault(); d.classList.remove('armed'); if (A.status !== 'Final') uploadFiles(d.dataset.drop, [...e.dataTransfer.files]); });
  pane.addEventListener('click', async e => {
    const vb = e.target.closest('[data-view]');
    if (vb) { const [id, i] = vb.dataset.view.split('|'); const f = A.checks[id].files[+i]; const w = window.open('', '_blank');
      try { const blob = await ghRaw(f.path); const url = URL.createObjectURL(new Blob([blob], {type: f.type || blob.type})); if (w) w.location = url; else location.href = url; } catch (err) { if (w) w.close(); alert(err.message); } return; }
    const rb = e.target.closest('[data-rmfile]');
    if (rb) { const [id, i] = rb.dataset.rmfile.split('|'); const f = A.checks[id].files[+i];
      if (!confirm(`Remove ${f.name}? It is deleted from the repo (still recoverable from its history).`)) return;
      try { await ghDelete(f.path, f.sha, `${A.client}: remove evidence ${f.name}`); } catch (err) { if (err.status !== 404 && !confirm('GitHub delete failed: ' + err.message + '\n\nRemove it from the list anyway?')) return; }
      A.checks[id].files.splice(+i, 1); touch(); refreshCard(id); return; }
  });
  pane.addEventListener('click', e => {
    const b = e.target.closest('[data-rate]'); if (!b || b.disabled) return;
    const id = b.dataset.rate; A.checks[id] = A.checks[id] || {}; A.checks[id].rating = b.dataset.v || '';
    if (!A.checks[id].rating) delete A.checks[id].rating;
    touch(); refreshCard(id);
  });
  const onField = e => {
    const k = e.target.dataset.f; if (!k) return;
    const [id, f] = k.split('|'); A.checks[id] = A.checks[id] || {};
    if (f.startsWith('x.')) { A.checks[id].extra = A.checks[id].extra || {}; A.checks[id].extra[f.slice(2)] = e.target.value; } else A.checks[id][f] = e.target.value;
    touch();
    if (f === 'evStatus') refreshCard(id);
  };
  pane.addEventListener('input', onField);
  pane.addEventListener('change', e => { if (e.target.tagName === 'SELECT') onField(e); });
}
function refreshCard(id) {
  const c = compute(A), r = c.rows.find(x => x.c.id === id), el = document.getElementById('c-' + id);
  if (!el) return;
  const wasOpen = el.querySelector('details').open;
  el.outerHTML = checkCard(r, c.tier, A.status === 'Final');
  document.getElementById('c-' + id).querySelector('details').open = wasOpen && !r.v.rating;
  const s = r.c.session, rs = c.rows.filter(x => x.c.session === s && x.inScope !== false);
  const tb = document.querySelector(`[data-tab="s${SESSIONS.indexOf(s) + 1}"] small`); if (tb) tb.textContent = `${rs.filter(x => x.v.rating).length}/${rs.length}`;
}
function sessionHint(s) {
  return {
    '1 Pre-work': 'No client time. Public lookups using the domain and website from Intake. Tech check rows can be Met only when Collected (screenshot).',
    '2 Documents': 'No client time. Rate from the documents received. If a document was Not received, write "Ask in Session 3" in Assessor notes and leave the row unrated until then.',
    '3 Owner interview': 'About 45 minutes. Collect any missing documents first and finish open Session 2 rows. Read each Steps question word for word and rate each row before moving on. Questions about computers, networks and backups wait for the IT person in Session 5.',
    '4 Finance interview': 'About 15 minutes with the person who pays the bills (Intake: person who pays bills).',
    '5 Screen share': 'About 60 minutes with the IT person or provider (Intake: email platform admin). The client drives; you say where to click. Take a screenshot for every row, named by row ID.'
  }[s] + ' If the client doesn\'t know, rate Not met with Evidence "Client unable to answer". Never round up.';
}

/* ---------- Scorecard ---------- */
// Plain-words reason for a rating, used for the overall rating and for each area.
function ratingReason(x) {
  if (x.score == null) return 'Nothing rated yet.';
  const critRows = x.rows.filter(r => r.v.rating === 'Not met' && r.c.weight === 'Critical');
  if (critRows.length) return `Red because ${critRows.length === 1 ? 'a Critical safeguard is' : critRows.length + ' Critical safeguards are'} Not met (${critRows.map(r => r.c.id).join(', ')}). Any Critical Not met makes it Red, whatever the score${x.score < .5 ? ` (the score, ${pct1(x.score)}, is also under 50%)` : ''}.`;
  if (x.score < .5) return `Red because the score is ${pct1(x.score)}, under 50%.`;
  if (x.score < .8) return `Yellow because the score is ${pct1(x.score)}, at least 50% but under 80%.`;
  return `Green: ${pct1(x.score)} with no Critical safeguard Not met.`;
}
function whyCard(c) {
  const o = c.overall; if (o.score == null) return '';
  const rows = c.areas.flatMap(a => a.rows);
  const crit = rows.filter(r => r.v.rating === 'Not met' && r.c.weight === 'Critical');
  const earned = 2*o.met + o.part, possible = 2*o.scored;
  const band = o.score < .5 ? 'Red' : o.score < .8 ? 'Yellow' : 'Green';
  const need = t => Math.max(0, Math.ceil(t*possible - earned - 1e-9));
  const nextT = o.score < .5 ? .5 : o.score < .8 ? .8 : null;
  const lines = [];
  lines.push(`<li><b>Why:</b> ${esc(ratingReason({score: o.score, rows}))}</li>`);
  if (crit.length) lines.push(`<li><b>Score alone:</b> ${pct1(o.score)} would be <span class="pill ${band}">${band}</span>. Moving each Critical item above to Partial or Met removes the forced Red.</li>`);
  if (nextT) { const n = need(nextT); lines.push(`<li><b>Next color by score:</b> ${Math.round(nextT*100)}% needs ${n} more point${n === 1 ? '' : 's'} (now ${earned} of ${possible}). Partial to Met = +1, Not met to Partial = +1, Not met to Met = +2. One point is about ${(100/possible).toFixed(1)}%.</li>`); }
  const sess = r => SESSIONS.indexOf(r.c.session) + 1;
  const movers = rows.filter(r => r.v.rating === 'Partial' || r.v.rating === 'Not met')
    .map(r => ({r, gain: r.v.rating === 'Not met' ? 2 : 1, crit: r.v.rating === 'Not met' && r.c.weight === 'Critical'}))
    .sort((x, y) => (y.crit - x.crit) || (WPTS[y.r.c.weight] * y.gain - WPTS[x.r.c.weight] * x.gain) || x.r.c.id.localeCompare(y.r.c.id)).slice(0, 8);
  return `<div class="card why"><h2>Why this rating</h2><p class="noprint"><a class="b ghost small" href="how-scoring-works.html" target="_blank" rel="noopener">How scoring works (assessor guide)</a></p><ul>${lines.join('')}</ul>
  ${movers.length ? `<h3>Safeguards with the most effect</h3><div class="scroll"><table><thead><tr><th>Safeguard</th><th>Area</th><th>Weight</th><th>Now</th><th>If Met</th><th>Fix</th></tr></thead><tbody>
  ${movers.map(({r, gain, crit}) => `<tr${crit ? ' class="critrow"' : ''}><td><a href="#a/${A.id}/s${sess(r)}" data-jump="${r.c.id}">${r.c.id}</a> ${esc(r.c.check)}</td><td>${esc(r.c.area)}</td><td><span class="pill ${r.c.weight}">${r.c.weight}</span></td><td>${r.v.rating}</td><td>+${(gain*100/possible).toFixed(1)}%${crit ? ' and lifts the forced Red' : ''}</td><td>${fixLink(r.c.fixId, true)}</td></tr>`).join('')}
  </tbody></table></div><p class="muted">Critical Not met items first, then by weight. Click a safeguard to jump to it.</p>` : ''}</div>`;
}
function renderScore(pane, c) {
  pane.innerHTML = `
  <div class="kpis"><div><small>Overall rating</small><b>${c.overall.rating ? `<span class="pill ${c.overall.rating}" style="font-size:18px">${c.overall.rating}</span>` : '–'}</b></div>
  <div><small>Overall score</small><b>${pct1(c.overall.score) || '–'}</b></div><div><small>Size tier</small><b>${c.tier || '–'}</b></div>
  <div><small>Critical items not met</small><b>${c.overall.crit}</b></div><div><small>Rated</small><b>${c.rated}/${c.inScopeCount || '–'}</b></div></div>
  <p class="muted noprint">The score and rating come from the ratings only (Met, Partial, Not met). Filling in evidence or intake clears the completeness lines below but does not move the percentage. Change a rating and the score changes. One rating moves the overall score by about 1%, so the scorecard shows one decimal; the report rounds to whole numbers.</p>
  ${whyCard(c)}
  <div class="card"><h2>Completeness check (all must be 0 before you leave)</h2><p class="muted noprint"><a href="how-scoring-works.html#complete" target="_blank" rel="noopener">What each line means</a></p>
  <div class="row noprint"><span class="muted">Calculated ${new Date().toLocaleTimeString([], {hour: 'numeric', minute: '2-digit', second: '2-digit'})} from your latest entries.</span><button class="b ghost small" id="recalc">Recalculate</button></div>
  ${!c.tier ? '<p class="warn">Enter the staff count on Intake first. Until then no safeguard is in scope.</p>' : ''}
  <table>${c.comp.map(([l, n], i) => { const items = compItems(c, i); return `<tr><td>${items.length ? `<details class="more"><summary>${esc(l)}</summary><ul>${items.join('')}</ul></details>` : esc(l)}</td><td class="${n ? 'nz' : 'zero'}">${n}</td></tr>`; }).join('')}</table>
  </div>
  <div class="card"><h2>Score by area</h2><div class="scroll"><table><thead><tr><th>Area</th><th>Rating</th><th>Score</th><th>Met</th><th>Partial</th><th>Not met</th><th>N/A</th><th>Not rated yet</th><th>Critical not met</th><th>Why</th></tr></thead><tbody>
  ${c.areas.map(x => `<tr><td>${x.name}</td><td>${x.rating ? `<span class="pill ${x.rating}">${x.rating}</span>` : ''}</td><td>${pct1(x.score)}</td><td>${x.met}</td><td>${x.part}</td><td>${x.nm}</td><td>${x.na}</td><td>${x.unrated}</td><td>${x.crit}</td><td class="small">${esc(ratingReason(x))}</td></tr>`).join('')}
  </tbody></table></div>
  <p class="muted">Met = 2 points, Partial = 1, Not met = 0. N/A and unrated items don't count. Green: 80%+ and no Critical Not met. Yellow: 50 to 79% and no Critical Not met. Red: under 50% or any Critical Not met. <a href="how-scoring-works.html#colors" target="_blank" rel="noopener">More on how scoring works</a>.</p></div>
  <div class="card"><h2>Before you leave</h2><ol>
  <li>Every line of the Completeness check is 0.</li>
  <li>Couldn't verify: ask about each item below. If they can show you now, set Evidence status to Collected and re-rate.<br>${c.cantVerify.length ? c.cantVerify.map(r => `<a href="#a/${A.id}/s${SESSIONS.indexOf(r.c.session) + 1}" data-jump="${r.c.id}">${esc(r.c.check)}</a>`).join('; ') : '<span class="muted">Nothing to verify.</span>'}</li>
  <li>For every Partial or Not met, capture any name, product or number the report needs in Client-specific detail. No callbacks.</li></ol></div>`;
  pane.insertAdjacentHTML('beforeend', closingCard(c));
  $('#recalc').onclick = () => renderAssessment();
  pane.addEventListener('click', e => { const j = e.target.closest('[data-jump]'); if (j) setTimeout(() => { const el = document.getElementById('c-' + j.dataset.jump); if (el) el.scrollIntoView({block: 'center'}); }, 60); });
}

/* ---------- Closing script ---------- */
function closingCard(c) {
  const o = c.overall; if (!o.rating) return '';
  const date = String(A.intake.r19 || '').trim(), n = o.crit;
  const means = o.rating === 'Red' ? `It doesn't mean you've been hacked. It means ${n ? `at least one of the protections we call critical is missing. ${n === 1 ? 'There is one' : `There are ${n}`}, and ${n === 1 ? 'it comes' : 'they come'} first` : 'too many of the protections we looked at are missing or only partly in place'}.`
    : o.rating === 'Yellow' ? `The most serious protections are at least partly in place, and there are still gaps worth closing.`
    : `Most protections are in place, and none of the most serious ones are missing.`;
  const good = o.met, top = c.fixes.slice(0, 3);
  return `<div class="card" id="closing"><h2>Closing script</h2><p class="muted">Read this with the client before you hang up, and leave time for questions. ${c.compOk ? '' : '<b>Not final yet: finish the completeness check first.</b>'}</p>
  <ol>
  <li>"Thank you. I have what I need."</li>
  <li>"We looked at ${o.scored} protections. ${good} ${good === 1 ? 'is' : 'are'} fully in place, ${o.part} ${o.part === 1 ? 'is' : 'are'} partly in place, and ${o.nm} ${o.nm === 1 ? 'is' : 'are'} missing."</li>
  <li>"Your overall color today is <b>${o.rating}</b>. ${esc(means)}"</li>
  ${top.length ? `<li>"The report will list everything in order. The first ${top.length === 1 ? 'thing' : top.length + ' things'} to do ${top.length === 1 ? 'is' : 'are'}:"<ul>${top.map(x => `<li>${esc(x.f.title)} <span class="muted">(who: ${esc(x.f.who)})</span></li>`).join('')}</ul></li>` : ''}
  <li>"What questions do you have about that?" Stop and answer them.</li>
  <li>${date ? `"You'll have the written report by <b>${esc(date)}</b>, and then we'll go through it together in a 45-minute call."` : `<span class="warn">Agree a report date and enter it on <a href="#a/${A.id}/intake">Intake</a>.</span> Then say when they'll have the report, and that you'll go through it together in a 45-minute call.`}</li>
  </ol></div>`;
}

function compItems(c, i) {
  const link = r => `<li><a href="#a/${A.id}/s${SESSIONS.indexOf(r.c.session) + 1}" data-jump="${r.c.id}">${r.c.id}</a> ${esc(r.c.check)}</li>`;
  const ins = c.rows.filter(r => r.inScope);
  if (i === 0) return ins.filter(r => !r.v.rating).map(link);
  if (i === 1) return ins.filter(r => !r.v.evStatus).map(link);
  if (i === 2) return ins.filter(r => !hasEvidence(r)).map(link);
  if (i === 4) return ins.filter(r => r.v.rating === 'Met' && (r.c.method === 'Tech check' || r.c.method === 'Document') && r.v.evStatus !== 'Collected').map(link);
  if (i === 5) return ins.filter(r => r.v.rating === 'N/A' && !RULES.naAllowed.includes(r.c.id)).map(link);
  if (i === 6) return c.rows.filter(r => r.inScope === false && r.v.rating).map(link);
  if (i === 7) return c.intakeMissing.map(m => `<li><a href="#a/${A.id}/intake">${esc(m)}</a></li>`);
  return [];
}

/* ---------- Report ---------- */
function reportHTML(c) {
  const I = k => esc(A.intake[k] || '');
  const client = esc(A.client);
  const top3 = c.fixes.slice(0, 3), top10 = c.fixes.slice(0, 10), rest = c.fixes.slice(10);
  const closedTop3 = top3.reduce((s, x) => s + x.open.length, 0);
  const critClosed = top3.reduce((s, x) => s + x.open.filter(r => r.c.weight === 'Critical').length, 0);
  const critOpen = c.rows.filter(r => r.score > 0 && r.c.weight === 'Critical').length;
  const n = k => c.areas.filter(a => a.rating === k).length;
  const ruleText = r => r.v.rating === 'Met' ? r.c.metIf : r.v.rating === 'Partial' ? r.c.partialIf : r.c.notMetIf;
  const effortWord = e => ({S: 'Small', M: 'Medium', L: 'Large'})[e] || e;
  const checkLink = r => `<a class="noprint idlink" href="#a/${A.id}/s${SESSIONS.indexOf(r.c.session) + 1}" data-jump="${r.c.id}">${r.c.id}</a> `;
  const fixTitle = id => (RULES.fixes.find(f => f.id === id) || {}).title || '';
  const finding = r => `<div class="finding"><p><span class="lbl">Finding:</span> ${checkLink(r)}${esc(r.c.gap)}</p>
    <p><span class="lbl">What we saw:</span> ${esc(extraText(r.c, r.v).concat(r.v.evidence ? [r.v.evidence] : []).join('. '))} <span class="muted">(${esc(r.v.evStatus)})</span></p>
    <p><span class="lbl">Why it matters:</span> ${esc(r.c.scenario)}</p>
    <p><span class="lbl">Rating:</span> ${esc(r.v.rating)}, because: ${esc(ruleText(r))}</p>
    ${r.score ? `<p><span class="lbl">Fixed by:</span> <span class="noprint idlink">${fixLink(r.c.fixId)}</span> ${esc(fixTitle(r.c.fixId))}</p>` : ''}
    ${r.score && String(r.v.detail || '').trim() ? `<p><span class="lbl">For ${client}:</span> ${esc(r.v.detail)}</p>` : ''}</div>`;
  const ext = RULES.externalView.map(id => c.rows.find(r => r.c.id === id)).filter(r => r && r.inScope && r.v.rating);
  return `
  <h1>AI-Era Cyber Risk Checkup: ${client}</h1>
  <p>Report date ${I('r19') || today()} · Assessment ${I('r18')} · Prepared by ${I('r20')}</p>
  <h2>Owner summary</h2>
  <p class="overall">Overall rating: <span class="pill ${c.overall.rating}">${c.overall.rating}</span> (${pct(c.overall.score)})</p>
  <p>${client} meets ${c.overall.met} of ${c.overall.scored} safeguards. ${n('Red')} of 7 areas are Red, ${n('Yellow')} are Yellow and ${n('Green')} are Green.${top3.length ? ` The ${top3.length === 3 ? 'three' : top3.length === 2 ? 'two' : 'one'} fix${top3.length > 1 ? 'es' : ''} below close${top3.length > 1 ? '' : 's'} ${closedTop3} gap${closedTop3 === 1 ? '' : 's'}, including ${critClosed} of your ${critOpen} most serious ones.` : ''}</p>
  <table><thead><tr><th>Area</th><th>Rating</th><th>Finding</th></tr></thead><tbody>
  ${c.areas.map(a => `<tr><td><a href="#area-${a.name.replace(/\W+/g, '-')}" data-area="1">${a.name}</a></td><td>${a.rating ? `<span class="pill ${a.rating}">${a.rating}</span>` : '–'}</td><td>${esc(a.sentence)}</td></tr>`).join('')}</tbody></table>
  ${top3.length ? `<h3 style="margin-top:18px">Do these ${top3.length === 3 ? 'three' : top3.length} first (30 days)</h3><ol>${top3.map(x => `<li><b>${esc(x.f.title)}</b> – effort: ${effortWord(x.effort)}, cost: ${esc(x.f.cost)}</li>`).join('')}</ol>` : ''}
  ${c.working.length ? `<p><b>What's working:</b> ${esc(c.working.slice(0, 6).join('; '))}</p>` : ''}

  <h2 class="pb">Top-10 fix list</h2>
  <table><thead><tr><th>#</th><th>Fix</th><th>Closes</th><th>Effort</th><th>Cost</th><th>Who</th><th>Target</th></tr></thead><tbody>
  ${top10.map(x => `<tr><td>${x.rank}</td><td>${esc(x.f.title)}</td><td>${esc(x.open.map(r => r.c.check).join(', '))}</td><td>${effortWord(x.effort)}</td><td>${esc(x.f.cost)}</td><td>${esc(x.f.who)}</td><td>${x.target}</td></tr>`).join('')}</tbody></table>
  ${top10.map(x => `<div class="finding"><h3>${x.rank}. <span class="noprint idlink">${fixLink(x.f.id)}</span> ${esc(x.f.title)}</h3><ol class="steps-list">${x.f.steps.map(s => `<li>${esc(s)}</li>`).join('')}</ol>${x.detail ? `<p><span class="lbl">For ${client}:</span> ${esc(x.detail)}</p>` : ''}${x.rank <= 3 ? `<p><span class="lbl">Why it matters:</span> ${esc(x.open.map(r => r.c.scenario).join(' '))}</p>` : ''}</div>`).join('')}

  <h2 class="pb">Posture report</h2>
  <h3>1. About this assessment</h3>
  <p>Assessment dates: ${I('r18')}. Interviewed: ${I('r17')}. The checkup covered ${c.inScopeCount} safeguards across seven areas, sized for a ${c.tier} business, using interviews, documents, public lookups and settings shown on screen.</p>
  <h3>2. Your business at a glance</h3>
  <table><tbody>
  ${[['Staff', `${I('r4')} (${c.tier})`], ['Locations', `${I('r6c')}${A.intake.r6a ? ' (primary: ' + I('r6a') + ')' : ''}`], ['Users with remote access', I('r7')], ['Email platform', I('r8')], ['Email security provider', I('r8b')], ['Email domain(s)', I('r9')], ['Website', I('r10')], ['IT provider', I('r12')], ['Cyber insurer', I('r15')], ['Accounting software', I('r16a')], ['Payroll / HR', I('r16p')], ['Industry and other key apps', I('r16i')]].map(([k, v]) => `<tr><th>${k}</th><td>${v}</td></tr>`).join('')}
  </tbody></table>
  <h3>3. Findings by area</h3>
  ${c.areas.map(a => {
    const open = a.rows.filter(r => r.score > 0).sort((x, y) => y.score - x.score);
    const met = a.rows.filter(r => r.v.rating === 'Met');
    return `<section class="area-block" id="area-${a.name.replace(/\W+/g, '-')}"><h3>${a.name}: <span class="pill ${a.rating}">${a.rating || '–'}</span> (${pct(a.score)})</h3><p>${esc(a.sentence)}</p>
      <details class="more noprint"><summary>All ${a.rows.length} safeguards in ${a.name} (assessor view, not printed)</summary><table class="mini"><thead><tr><th>Safeguard</th><th>Rating</th><th>Evidence status</th><th>Weight</th></tr></thead><tbody>
      ${a.rows.slice().sort((x, y) => x.c.id.localeCompare(y.c.id, undefined, {numeric: true})).map(r => `<tr><td>${checkLink(r)}${esc(r.c.check)}</td><td>${r.v.rating ? `<span class="pill r-${r.v.rating.replace(/\W/g, '')}">${esc(r.v.rating)}</span>` : '<span class="muted">Not rated</span>'}</td><td>${esc(r.v.evStatus || '')}</td><td>${r.c.weight}</td></tr>`).join('')}</tbody></table></details>
      ${open.map(finding).join('')}
      ${met.length ? `<p><span class="lbl">Met:</span> ${met.map(r => checkLink(r) + esc(r.c.check)).join('; ')}</p>` : ''}</section>`;
  }).join('')}
  <h3>4. External view</h3>
  <p class="muted">What anyone on the internet can see about your domain, email and website.</p>
  ${ext.map(r => `<p>${checkLink(r)}<b>${esc(r.c.check)}</b>: ${esc(r.v.rating)}. ${esc(extraText(r.c, r.v).concat(r.v.evidence ? [r.v.evidence] : []).join('. '))}</p>`).join('')}
  <h3>5. Items we couldn't verify</h3>
  ${c.cantVerify.length ? `<p>These were rated from what we were told, or we could not collect proof. Showing proof can raise the rating.</p><ul>${c.cantVerify.map(r => `<li>${checkLink(r)}${esc(r.c.check)} (${esc(r.v.evStatus)})</li>`).join('')}</ul>` : '<p>None. Every open item was verified.</p>'}
  ${rest.length ? `<h3>6. Remaining fixes (next 6 months)</h3><table><thead><tr><th>#</th><th>Fix</th><th>Effort</th><th>Cost</th><th>Who</th></tr></thead><tbody>${rest.map(x => `<tr><td>${x.rank}</td><td>${esc(x.f.title)}</td><td>${effortWord(x.effort)}</td><td>${esc(x.f.cost)}</td><td>${esc(x.f.who)}</td></tr>`).join('')}</tbody></table>` : ''}
  <h3>${rest.length ? 7 : 6}. Limits of this assessment</h3>
  <p>${esc(RULES.limitsText.replace(/\{client\}/g, A.client))}</p>

  <h2 class="pb">Appendix: full checklist</h2>
  <table class="appendix"><thead><tr><th>ID</th><th>Safeguard</th><th>Area</th><th>Weight</th><th>Rating</th><th>Evidence status</th><th>NIST CSF</th></tr></thead><tbody>
  ${c.rows.filter(r => r.inScope).sort((x, y) => x.c.id.localeCompare(y.c.id, undefined, {numeric: true})).map(r => `<tr><td>${r.c.id}</td><td>${esc(r.c.check)}</td><td>${r.c.area}</td><td>${r.c.weight}</td><td>${esc(r.v.rating)}</td><td>${esc(r.v.evStatus)}</td><td>${r.c.nist}</td></tr>`).join('')}
  </tbody></table>`;
}
function renderReport(pane, c) {
  const frozen = A.status === 'Final';
  pane.innerHTML = `
  <div class="card qa noprint">
    <h2>Report day</h2>
    ${c.compOk ? '<p class="zero">Completeness check is all 0.</p>' : '<p class="warn">The Completeness check is not all 0 yet (see Scorecard). The report below is a preview.</p>'}
    ${RULES.limitsDraft ? '<p class="note">The "Limits of this assessment" wording is a draft. Edit limitsText in rules/rules.json once you have settled it.</p>' : ''}
    <div class="row">
      ${frozen ? `<span>Frozen ${esc(fmtTime(A.frozenAt))}. No rating changes after this point.</span><button class="b ghost small" id="unfreeze">Reopen for changes</button>`
        : `<button class="b" id="freeze" ${c.compOk ? '' : 'disabled'}>Mark final (freeze ratings)</button>`}
      <button class="b ghost" id="printBtn">Print or save as PDF</button>
      <a class="b ghost" href="how-scoring-works.html#top" target="_blank" rel="noopener">How the ranking and colors work</a>
    </div>
    <details class="more"><summary>Quality check before sending (every item must be yes)</summary><ol>
      <li>Overall and area ratings match the Scorecard.</li><li>Top 3 are ranks 1 to 3, in that order.</li><li>Top 10 targets follow the 30/60/90 rule.</li>
      <li>Every fix title matches the library word for word.</li><li>No safeguard IDs or NIST codes outside the appendix.</li><li>Every Red area names its reason.</li>
      <li>Every open safeguard has evidence and its evidence status.</li><li>The couldn't-verify list matches the evidence status column.</li>
      <li>Client name, dates and interviewees are correct on every page.</li><li>The limits section is present and unchanged.</li></ol></details>
  </div>
  <div id="report">${c.overall.scored ? reportHTML(c) : '<p class="muted">Rate some safeguards to see the report.</p>'}</div>`;
  $('#printBtn').onclick = () => { const t = document.title; document.title = `${A.client} Cyber Risk Checkup report ${today()}`; print(); document.title = t; };
  if ($('#freeze')) $('#freeze').onclick = () => { A.status = 'Final'; A.frozenAt = new Date().toISOString(); touch(); renderAssessment(); };
  if ($('#unfreeze')) $('#unfreeze').onclick = () => { if (confirm('Reopen this assessment for changes? Only do this if the report has not been sent.')) { A.status = 'In progress'; delete A.frozenAt; touch(); renderAssessment(); } };
}

/* ---------- Evidence zip ---------- */
async function downloadEvidence() {
  const btn = $('#zipBtn');
  if (!CONN || !CONN.token) { alert('Connect to GitHub first.'); return; }
  btn.disabled = true;
  try {
    if (!window.JSZip) await new Promise((ok, bad) => { const s = document.createElement('script'); s.src = 'https://cdn.jsdelivr.net/npm/jszip@3.10.1/dist/jszip.min.js'; s.onload = ok; s.onerror = () => bad(new Error('Could not load the zip library. Check your internet connection.')); document.head.appendChild(s); });
    const c = compute(A), zip = new JSZip(), lines = [['Safeguard ID', 'Area', 'Safeguard', 'Rating', 'Evidence status', 'File', 'Original name', 'Added']];
    const all = c.rows.flatMap(r => (r.v.files || []).map(f => ({r, f})));
    let done = 0;
    for (const {r, f} of all) {
      btn.textContent = `Downloading ${++done} of ${all.length}…`;
      zip.file(`${SESSIONS.indexOf(r.c.session) + 1} ${r.c.session.slice(2)}/${f.name}`, await ghRaw(f.path));
      lines.push([r.c.id, r.c.area, r.c.check, r.v.rating || '', r.v.evStatus || '', f.name, f.original || '', f.addedAt || '']);
    }
    zip.file('index.csv', lines.map(l => l.map(x => '"' + String(x).replace(/"/g, '""') + '"').join(',')).join('\r\n'));
    const blob = await zip.generateAsync({type: 'blob'});
    const link = document.createElement('a'); link.href = URL.createObjectURL(blob); link.download = `${A.client.replace(/[\\/:*?"<>|]+/g, '')} evidence ${today()}.zip`; link.click();
  } catch (e) { alert(e.message); }
  btn.disabled = false; btn.textContent = 'Download evidence';
}

/* ---------- Excel ---------- */
async function exportExcel() {
  const btn = $('#xlsBtn'); btn.disabled = true; btn.textContent = 'Preparing…';
  try {
    if (!window.XLSX) await new Promise((ok, bad) => { const s = document.createElement('script'); s.src = 'https://cdn.sheetjs.com/xlsx-0.20.3/package/dist/xlsx.full.min.js'; s.onload = ok; s.onerror = () => bad(new Error('Could not load the Excel library. Check your internet connection.')); document.head.appendChild(s); });
    const c = compute(A), X = window.XLSX, wb = X.utils.book_new();
    const add = (name, aoa, widths) => { const ws = X.utils.aoa_to_sheet(aoa); if (widths) ws['!cols'] = widths.map(w => ({wch: w})); X.utils.book_append_sheet(wb, ws, name); };
    add('Intake', [['Field', 'Answer'], ...RULES.intake.map(f => [f.label, A.intake[f.key] || '']), [], ['Document', 'Used for', 'Status'], ...RULES.documents.map(d => [d.doc, d.usedFor, A.docs[d.key] || ''])], [60, 50, 16]);
    add('Safeguards', [['ID', 'Area', 'Safeguard', 'Session', 'In scope', 'Rating', 'Evidence status', 'Evidence', 'Client-specific detail', 'Assessor notes', 'Details', 'Screenshots', 'Weight', 'Method', 'Fix ID', 'Gap score', 'Gap statement'],
      ...c.rows.map(r => [r.c.id, r.c.area, r.c.check, r.c.session, r.inScope == null ? '' : r.inScope ? 'Yes' : 'No', r.v.rating || '', r.v.evStatus || '', r.v.evidence || '', r.v.detail || '', r.v.notes || '', extraText(r.c, r.v).join('; '), (r.v.files || []).map(f => f.name).join(', '), r.c.weight, r.c.method, r.c.fixId, r.score, r.c.gap])], [7, 10, 40, 18, 8, 9, 13, 50, 30, 30, 40, 24, 9, 11, 6, 6, 50]);
    add('Scorecard', [['Client', A.client], ['Size tier', c.tier], ['Overall rating', c.overall.rating], ['Overall score', c.overall.score == null ? '' : Math.round(c.overall.score * 1000) / 10 + '%'], ['Critical items not met', c.overall.crit], [],
      ['Area', 'Rating', 'Score', 'Met', 'Partial', 'Not met', 'N/A', 'Not rated yet', 'Critical not met', 'Finding'], ...c.areas.map(a => [a.name, a.rating, a.score == null ? '' : Math.round(a.score * 1000) / 10 + '%', a.met, a.part, a.nm, a.na, a.unrated, a.crit, a.sentence]),
      [], ['Completeness check', 'Count'], ...c.comp], [28, 10, 8, 6, 8, 8, 6, 12, 14, 80]);
    add('Ranked fixes', [['Rank', 'Fix ID', 'Fix', 'Safeguards it closes', 'Effort', 'Cost', 'Who', 'Target', 'Client-specific detail'], ...c.fixes.map(x => [x.rank, x.f.id, x.f.title, x.open.map(r => r.c.check).join('; '), x.effort, x.f.cost, x.f.who, x.target, x.detail])], [6, 6, 60, 60, 7, 9, 18, 14, 40]);
    X.writeFile(wb, `${A.client.replace(/[\\/:*?"<>|]+/g, '')} Checkup ${today()}.xlsx`);
  } catch (e) { alert(e.message); }
  btn.disabled = false; btn.textContent = 'Export to Excel';
}

/* ---------- Settings ---------- */
function openSettings() {
  const f = $('#connForm');
  if (CONN) { f.owner.value = CONN.owner; f.repo.value = CONN.repo; }
  f.token.value = ''; f.token.placeholder = CONN && CONN.token ? 'Saved. Paste a new token to replace it.' : 'github_pat_…';
  $('#connMsg').textContent = '';
  $('#settings').showModal();
}
$('#settingsBtn').onclick = openSettings;
$('#connectBtn').onclick = async e => {
  e.preventDefault();
  const f = $('#connForm'), msg = $('#connMsg');
  const token = f.token.value.trim() || (CONN && CONN.token);
  if (!token) { msg.textContent = 'Paste a token first.'; return; }
  const prev = CONN;
  CONN = {owner: f.owner.value.trim(), repo: f.repo.value.trim(), token};
  msg.textContent = 'Checking…';
  try {
    const repo = await gh('');
    if (!repo) throw new Error('Repo not found, or the token cannot see it.');
    if (!repo.private) throw new Error('That repo is public. Client data must only go in a private repo.');
    if (repo.permissions && !repo.permissions.push) throw new Error('The token can read but not write. Give it Contents: Read and write.');
    await loadRulesRemote();
    LS.set('conn', CONN); setConn();
    msg.textContent = 'Connected. Syncing assessments…';
    await pullAll();
    $('#settings').close(); route();
  } catch (err) { CONN = prev; msg.textContent = 'Could not connect: ' + err.message; }
};
$('#disconnectBtn').onclick = () => {
  if (!confirm('Sign out? The token is removed from this browser. Assessments stay on this device.')) return;
  CONN = null; LS.del('conn'); setConn(); $('#settings').close(); route();
};
$('#rulesFile').onchange = async e => {
  try { const r = JSON.parse(await e.target.files[0].text()); if (!r.checklist || !r.fixes) throw new Error('Not a rules file.'); RULES = r; LS.set('rules', r); $('#connMsg').textContent = 'Rules loaded: ' + r.version; route(); }
  catch (err) { $('#connMsg').textContent = 'Could not open the rules file: ' + err.message; }
};
$('#dlRules').onclick = () => {
  if (!RULES) { $('#connMsg').textContent = 'No rules loaded yet.'; return; }
  const link = document.createElement('a'); link.href = URL.createObjectURL(new Blob([JSON.stringify(RULES, null, 1)], {type: 'application/json'})); link.download = 'rules.json'; link.click();
};

/* ---------- Start ---------- */
setConn();
(async () => {
  if (CONN && CONN.token) {
    try { await loadRulesRemote(); await pullAll(); } catch (e) { lastErr = e.message; }
  }
  route();
  if (!RULES && !(CONN && CONN.token)) openSettings();
})();
})();
