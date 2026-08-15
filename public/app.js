// // app.js — no build step, no framework. Talks to the /api routes and
// // drives a vis-network graph plus the two side panels.

// const state = {
//   graph: null,          // ForceGraph instance
//   allEdges: [],          // {source, target}
//   vulnerable: {},         // name -> severity
//   selectedCve: null,
//   dbReady: true,
// };

// const el = (id) => document.getElementById(id);

// // ---------------------------------------------------------------------
// // Health check — shows the DB-down banner and disables querying instead
// // of failing silently.
// // ---------------------------------------------------------------------
// async function checkHealth() {
//   try {
//     const res = await fetch('/api/health');
//     const data = await res.json();
//     state.dbReady = data.dbReady;
//     el('db-banner').classList.toggle('hidden', data.dbReady);
//     if (!data.dbReady && data.error) {
//       el('db-banner-text').textContent = `Can't reach CognoDB: ${data.error}`;
//     }
//     return data.dbReady;
//   } catch {
//     state.dbReady = false;
//     el('db-banner').classList.remove('hidden');
//     return false;
//   }
// }

// async function api(path) {
//   const res = await fetch(path);
//   if (res.status === 503) {
//     await checkHealth();
//     throw new Error('database_unreachable');
//   }
//   if (!res.ok) {
//     const body = await res.json().catch(() => ({}));
//     throw new Error(body.message || `Request failed (${res.status})`);
//   }
//   return res.json();
// }

// // ---------------------------------------------------------------------
// // Graph rendering (vis-network)
// // ---------------------------------------------------------------------
// function severityColor(sev) {
//   return {
//     CRITICAL: '#E5484D', HIGH: '#F2994A', MEDIUM: '#F2C94C', LOW: '#6FCF97',
//   }[sev] || '#3D4756';
// }

// async function loadGraph() {
//   const canvasContainer = el('graph-canvas');
//   const empty = el('graph-empty');
//   try {
//     const { edges, vulnerable } = await api('/api/graph');
//     state.allEdges = edges;
//     state.vulnerable = vulnerable;

//     if (edges.length === 0) {
//       empty.classList.remove('hidden');
//       return;
//     }
//     empty.classList.add('hidden');

//     const nodeNames = new Set();
//     edges.forEach((e) => { nodeNames.add(e.source); nodeNames.add(e.target); });

//     const nodes = [...nodeNames].map((name) => ({
//       id: name,
//       label: name,
//       r: vulnerable[name] ? 10 : 6,
//       color: vulnerable[name] ? severityColor(vulnerable[name]) : '#2A3441',
//       border: vulnerable[name] ? severityColor(vulnerable[name]) : '#3D4756',
//     }));

//     if (!state.graph) {
//       state.graph = new ForceGraph(canvasContainer, { onNodeClick: selectPackage });
//     }
//     state.graph.setData(nodes, edges);
//     populatePackageOptions();
//   } catch (err) {
//     if (err.message !== 'database_unreachable') console.error(err);
//   }
// }

// // Fills the shared <datalist> used by the path finder's From/To fields and
// // the report form's Package field, so typing gets suggestions instead of
// // requiring exact recall of package names.
// function populatePackageOptions() {
//   const datalist = el('package-options');
//   if (!datalist) return;
//   const names = new Set();
//   state.allEdges.forEach((e) => { names.add(e.source); names.add(e.target); });
//   datalist.innerHTML = [...names].sort().map((n) => `<option value="${escapeAttr(n)}"></option>`).join('');
// }

// // Highlights the propagation path for a blast-radius result: a signal
// // travelling outward from the vulnerable package, ring by ring (hop 1,
// // then hop 2, etc.) — the tool's signature moment.
// function pulsePropagation(vulnerableName, exposedByHop) {
//   if (!state.graph) return;
//   const maxHop = Math.max(0, ...exposedByHop.map((e) => e.hops));
//   const sequence = [{ id: vulnerableName, delayMs: 0 }].concat(
//     exposedByHop.map((e) => ({ id: e.name, delayMs: e.hops * 220 }))
//   );
//   state.graph.pulse(sequence);
//   state.graph.focus(vulnerableName, 1.1);
//   void maxHop; // reserved for future use (e.g. legend depth indicator)
// }

// // ---------------------------------------------------------------------
// // CVE feed
// // ---------------------------------------------------------------------
// async function loadCveFeed() {
//   const list = el('cve-list');
//   try {
//     const cves = await api('/api/cves');
//     list.innerHTML = '';
//     if (cves.length === 0) {
//       list.innerHTML = '<p class="path-empty">No CVEs in the graph yet.</p>';
//       return;
//     }
//     const tpl = el('tpl-cve-row');
//     cves.forEach((cve) => {
//       const node = tpl.content.cloneNode(true);
//       const btn = node.querySelector('.cve-row');
//       node.querySelector('.cve-severity').classList.add(cve.severity);
//       node.querySelector('.cve-id').textContent = cve.cveId;
//       node.querySelector('.cve-pkg').textContent = cve.vulnerablePackage;
//       node.querySelector('.cve-count').textContent =
//         cve.exposedCount === 0 ? 'no exposure' : `${cve.exposedCount} exposed`;
//       btn.addEventListener('click', () => selectCve(cve.cveId, btn));
//       list.appendChild(node);
//     });
//   } catch (err) {
//     if (err.message !== 'database_unreachable') {
//       list.innerHTML = `<p class="path-error">Couldn't load CVEs: ${err.message}</p>`;
//     }
//   }
// }

// async function selectCve(cveId, btnEl) {
//   document.querySelectorAll('.cve-row').forEach((b) => b.classList.remove('active'));
//   if (btnEl) btnEl.classList.add('active');

//   const detailEmpty = el('detail-empty');
//   const detailContent = el('detail-content');
//   detailEmpty.classList.add('hidden');
//   detailContent.classList.remove('hidden');
//   detailContent.innerHTML = '<p class="path-empty">Tracing blast radius…</p>';

//   try {
//     const result = await api(`/api/cves/${encodeURIComponent(cveId)}/blast-radius`);
//     state.selectedCve = result;
//     renderCveDetail(result);
//     el('graph-title').textContent = `Blast radius — ${result.cveId}`;
//     pulsePropagation(result.vulnerablePackage, result.exposed);
//   } catch (err) {
//     if (err.message !== 'database_unreachable') {
//       detailContent.innerHTML = `<p class="path-error">${err.message}</p>`;
//     }
//   }
// }

// function renderCveDetail(result) {
//   const content = el('detail-content');
//   const exposedRows = result.exposed
//     .sort((a, b) => a.hops - b.hops)
//     .map((e) => `
//       <div class="exposed-row" data-pkg="${escapeAttr(e.name)}">
//         <span class="exposed-name">${escapeHtml(e.name)}</span>
//         <span class="exposed-meta">
//           ${e.owners.length ? e.owners.map((o) => `<span class="owner-badge">${escapeHtml(o)}</span>`).join('') : ''}
//           <span class="hop-badge">${e.hops} hop${e.hops === 1 ? '' : 's'}</span>
//         </span>
//       </div>
//     `).join('') || '<p class="pill-empty">Nothing in the graph transitively depends on this package.</p>';

//   content.innerHTML = `
//     <div class="detail-kicker">${result.severity} · ${result.exposed.length} exposed</div>
//     <h3 class="detail-title">${escapeHtml(result.cveId)}</h3>
//     <p class="detail-desc">${escapeHtml(result.description)}</p>
//     <div class="detail-section-title">Vulnerable package</div>
//     <div class="pill-list"><span class="pill">${escapeHtml(result.vulnerablePackage)}</span></div>
//     <div class="detail-section-title">Exposed via dependency chain</div>
//     <div class="exposed-list">${exposedRows}</div>
//   `;

//   content.querySelectorAll('.exposed-row').forEach((row) => {
//     row.addEventListener('click', () => selectPackage(row.dataset.pkg));
//   });
// }

// // ---------------------------------------------------------------------
// // Package detail (from search or graph click)
// // ---------------------------------------------------------------------
// async function selectPackage(name) {
//   const detailEmpty = el('detail-empty');
//   const detailContent = el('detail-content');
//   detailEmpty.classList.add('hidden');
//   detailContent.classList.remove('hidden');
//   detailContent.innerHTML = '<p class="path-empty">Loading package…</p>';

//   try {
//     const pkg = await api(`/api/packages/${encodeURIComponent(name)}`);
//     renderPackageDetail(pkg);
//     if (state.graph) state.graph.focus(name, 1.6);
//   } catch (err) {
//     if (err.message !== 'database_unreachable') {
//       detailContent.innerHTML = `<p class="path-error">${err.message}</p>`;
//     }
//   }
// }

// function renderPackageDetail(pkg) {
//   const content = el('detail-content');
//   const pills = (arr) => arr.length
//     ? arr.map((n) => `<span class="pill">${escapeHtml(n)}</span>`).join('')
//     : '<span class="pill-empty">none</span>';

//   const cveBadges = pkg.cves.length
//     ? pkg.cves.map((c) => `<span class="pill cve-pill"><i class="dot" style="background:${severityColor(c.severity)}"></i>${escapeHtml(c.id)}</span>`).join('')
//     : '<span class="pill-empty">no known CVEs</span>';

//   content.innerHTML = `
//     <div class="detail-kicker">${escapeHtml(pkg.ecosystem)} · v${escapeHtml(pkg.version)}</div>
//     <h3 class="detail-title">${escapeHtml(pkg.name)}</h3>
//     <div class="detail-section-title">Owned by</div>
//     <div class="pill-list">${pkg.owners.length ? pills(pkg.owners) : '<span class="pill-empty">no owning team on file</span>'}</div>
//     <div class="detail-section-title">Vulnerabilities</div>
//     <div class="pill-list">${cveBadges}</div>
//     <div class="detail-section-title">Depends on (${pkg.dependencies.length})</div>
//     <div class="pill-list">${pills(pkg.dependencies)}</div>
//     <div class="detail-section-title">Depended on by (${pkg.dependents.length})</div>
//     <div class="pill-list">${pills(pkg.dependents)}</div>
//   `;
// }

// // ---------------------------------------------------------------------
// // Search
// // ---------------------------------------------------------------------
// let searchDebounce = null;
// function setupSearch() {
//   const input = el('search-input');
//   const results = el('search-results');

//   input.addEventListener('input', () => {
//     clearTimeout(searchDebounce);
//     const term = input.value.trim();
//     if (!term) { results.classList.add('hidden'); return; }
//     searchDebounce = setTimeout(async () => {
//       try {
//         const matches = await api(`/api/packages/search?q=${encodeURIComponent(term)}`);
//         renderSearchResults(matches);
//       } catch (err) {
//         if (err.message !== 'database_unreachable') results.classList.add('hidden');
//       }
//     }, 200);
//   });

//   document.addEventListener('click', (e) => {
//     if (!results.contains(e.target) && e.target !== input) results.classList.add('hidden');
//   });
// }

// function renderSearchResults(matches) {
//   const results = el('search-results');
//   results.innerHTML = '';
//   if (matches.length === 0) {
//     results.innerHTML = '<div class="search-empty">No packages match.</div>';
//   } else {
//     matches.forEach((m) => {
//       const row = document.createElement('button');
//       row.className = 'search-result-row';
//       row.innerHTML = `<span class="search-result-name">${escapeHtml(m.name)}</span><span class="search-result-eco">${escapeHtml(m.ecosystem)}</span>`;
//       row.addEventListener('click', () => {
//         results.classList.add('hidden');
//         el('search-input').value = '';
//         selectPackage(m.name);
//       });
//       results.appendChild(row);
//     });
//   }
//   results.classList.remove('hidden');
// }

// // ---------------------------------------------------------------------
// // View toggle (CVE feed / Path finder)
// // ---------------------------------------------------------------------
// function setupViewToggle() {
//   document.querySelectorAll('.view-btn').forEach((btn) => {
//     btn.addEventListener('click', () => {
//       document.querySelectorAll('.view-btn').forEach((b) => { b.classList.remove('active'); b.setAttribute('aria-selected', 'false'); });
//       btn.classList.add('active');
//       btn.setAttribute('aria-selected', 'true');
//       const view = btn.dataset.view;
//       document.querySelectorAll('.view-pane').forEach((pane) => {
//         pane.classList.toggle('hidden', pane.id !== `view-${view}`);
//       });
//     });
//   });
// }

// function setupPathFinder() {
//   el('path-submit').addEventListener('click', async () => {
//     const from = el('path-from').value.trim();
//     const to = el('path-to').value.trim();
//     const resultEl = el('path-result');
//     if (!from || !to) {
//       resultEl.innerHTML = '<p class="path-error">Enter both a starting and target package.</p>';
//       return;
//     }
//     resultEl.innerHTML = '<p class="path-empty">Searching…</p>';
//     try {
//       const data = await api(`/api/paths?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`);
//       resultEl.innerHTML = `
//         <p class="path-empty">${data.hops} hop${data.hops === 1 ? '' : 's'}</p>
//         <div class="path-chain">
//           ${data.chain.map((n, i) => `<span class="path-chain-node">${escapeHtml(n)}</span>${i < data.chain.length - 1 ? '<span class="path-chain-arrow">→</span>' : ''}`).join('')}
//         </div>
//       `;
//       if (state.graph) {
//         state.graph.pulse(data.chain.map((n, i) => ({ id: n, delayMs: i * 180, color: '#57C7D4' })));
//         state.graph.focus(data.chain[0], 1.1);
//       }
//     } catch (err) {
//       if (err.message === 'database_unreachable') return;
//       resultEl.innerHTML = err.message.includes('404') || err.message === 'no_path_found'
//         ? '<p class="path-error">No dependency path exists between those two packages.</p>'
//         : `<p class="path-error">${escapeHtml(err.message)}</p>`;
//     }
//   });
// }

// // ---------------------------------------------------------------------
// // Report a vulnerability (the one write path in the app)
// // ---------------------------------------------------------------------
// function setupReportForm() {
//   el('report-submit').addEventListener('click', async () => {
//     const packageName = el('report-package').value.trim();
//     const cveId = el('report-cve-id').value.trim();
//     const severity = el('report-severity').value;
//     const description = el('report-description').value.trim();
//     const resultEl = el('report-result');
//     const submitBtn = el('report-submit');

//     if (!packageName || !cveId || !description) {
//       resultEl.innerHTML = '<p class="path-error">Fill in package, CVE ID, and description.</p>';
//       return;
//     }

//     submitBtn.disabled = true;
//     resultEl.innerHTML = '<p class="path-empty">Writing to CognoDB…</p>';

//     try {
//       const res = await fetch('/api/cves', {
//         method: 'POST',
//         headers: { 'Content-Type': 'application/json' },
//         body: JSON.stringify({ packageName, cveId, severity, description }),
//       });
//       const data = await res.json().catch(() => ({}));
//       if (!res.ok) throw new Error(data.message || 'Could not add the vulnerability.');

//       el('report-package').value = '';
//       el('report-cve-id').value = '';
//       el('report-description').value = '';
//       resultEl.innerHTML = `<p class="path-empty">Added ${escapeHtml(cveId)}. Recomputing blast radius…</p>`;

//       await loadGraph();
//       await loadCveFeed();

//       // Jump to the CVE feed and select the new entry so the updated
//       // blast radius is visible immediately — the point of this form.
//       document.querySelector('.view-btn[data-view="cves"]').click();
//       const newRow = [...document.querySelectorAll('.cve-row')]
//         .find((row) => row.querySelector('.cve-id').textContent === cveId);
//       if (newRow) selectCve(cveId, newRow);
//       resultEl.innerHTML = '';
//     } catch (err) {
//       resultEl.innerHTML = `<p class="path-error">${escapeHtml(err.message)}</p>`;
//     } finally {
//       submitBtn.disabled = false;
//     }
//   });
// }

// // ---------------------------------------------------------------------
// // Utils
// // ---------------------------------------------------------------------
// function escapeHtml(str) {
//   const d = document.createElement('div');
//   d.textContent = String(str ?? '');
//   return d.innerHTML;
// }
// function escapeAttr(str) { return escapeHtml(str).replace(/"/g, '&quot;'); }

// // ---------------------------------------------------------------------
// // Boot
// // ---------------------------------------------------------------------
// (async function init() {
//   setupSearch();
//   setupViewToggle();
//   setupPathFinder();
//   setupReportForm();
//   const healthy = await checkHealth();
//   await loadGraph();
//   if (healthy) await loadCveFeed();
//   else {
//     el('cve-list').innerHTML = '';
//   }
//   // Poll health quietly so the banner clears itself once the DB recovers.
//   setInterval(async () => {
//     const wasDown = !state.dbReady;
//     const nowUp = await checkHealth();
//     if (wasDown && nowUp) {
//       await loadGraph();
//       await loadCveFeed();
//     }
//   }, 8000);
// })();



// app.js — no build step, no framework. Talks to the /api routes and
// drives the hand-rolled force-directed graph (graph.js) plus the three
// side panels (CVE feed, Path finder, Report CVE).

const state = {
  graph: null,          // ForceGraph instance
  allEdges: [],          // {source, target}
  vulnerable: {},         // name -> severity
  selectedCve: null,
  dbReady: true,
};

const el = (id) => document.getElementById(id);

// ---------------------------------------------------------------------
// Health check — shows the DB-down banner and disables querying instead
// of failing silently.
// ---------------------------------------------------------------------
async function checkHealth() {
  try {
    const res = await fetch('/api/health');
    const data = await res.json();
    state.dbReady = data.dbReady;
    el('db-banner').classList.toggle('hidden', data.dbReady);
    if (!data.dbReady && data.error) {
      el('db-banner-text').textContent = `Can't reach CognoDB: ${data.error}`;
    }
    return data.dbReady;
  } catch {
    state.dbReady = false;
    el('db-banner').classList.remove('hidden');
    return false;
  }
}

async function api(path) {
  const res = await fetch(path);
  if (res.status === 503) {
    await checkHealth();
    throw new Error('database_unreachable');
  }
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.message || `Request failed (${res.status})`);
  }
  return res.json();
}

// ---------------------------------------------------------------------
// Graph rendering (vis-network)
// ---------------------------------------------------------------------
function severityColor(sev) {
  return {
    CRITICAL: '#E5484D', HIGH: '#F2994A', MEDIUM: '#F2C94C', LOW: '#6FCF97',
  }[sev] || '#3D4756';
}

async function loadGraph() {
  const canvasContainer = el('graph-canvas');
  const empty = el('graph-empty');
  try {
    const { edges, vulnerable } = await api('/api/graph');
    state.allEdges = edges;
    state.vulnerable = vulnerable;

    if (edges.length === 0) {
      empty.classList.remove('hidden');
      return;
    }
    empty.classList.add('hidden');

    const nodeNames = new Set();
    edges.forEach((e) => { nodeNames.add(e.source); nodeNames.add(e.target); });

    const nodes = [...nodeNames].map((name) => ({
      id: name,
      label: name,
      r: vulnerable[name] ? 10 : 6,
      color: vulnerable[name] ? severityColor(vulnerable[name]) : '#2A3441',
      border: vulnerable[name] ? severityColor(vulnerable[name]) : '#3D4756',
    }));

    if (!state.graph) {
      state.graph = new ForceGraph(canvasContainer, { onNodeClick: selectPackage });
    }
    state.graph.setData(nodes, edges);
    populatePackageOptions();
  } catch (err) {
    if (err.message !== 'database_unreachable') console.error(err);
  }
}

// Fills the shared <datalist> used by the path finder's From/To fields and
// the report form's Package field, so typing gets suggestions instead of
// requiring exact recall of package names.
function populatePackageOptions() {
  const datalist = el('package-options');
  if (!datalist) return;
  const names = new Set();
  state.allEdges.forEach((e) => { names.add(e.source); names.add(e.target); });
  datalist.innerHTML = [...names].sort().map((n) => `<option value="${escapeAttr(n)}"></option>`).join('');
}

// Highlights the propagation path for a blast-radius result: a signal
// travelling outward from the vulnerable package, ring by ring (hop 1,
// then hop 2, etc.) — the tool's signature moment.
function pulsePropagation(vulnerableName, exposedByHop) {
  if (!state.graph) return;
  const maxHop = Math.max(0, ...exposedByHop.map((e) => e.hops));
  const sequence = [{ id: vulnerableName, delayMs: 0 }].concat(
    exposedByHop.map((e) => ({ id: e.name, delayMs: e.hops * 220 }))
  );
  state.graph.pulse(sequence);
  state.graph.focus(vulnerableName, 1.1);
  void maxHop; // reserved for future use (e.g. legend depth indicator)
}

// ---------------------------------------------------------------------
// CVE feed
// ---------------------------------------------------------------------
async function loadCveFeed() {
  const list = el('cve-list');
  try {
    const cves = await api('/api/cves');
    list.innerHTML = '';
    if (cves.length === 0) {
      list.innerHTML = '<p class="path-empty">No CVEs in the graph yet.</p>';
      return;
    }
    const tpl = el('tpl-cve-row');
    cves.forEach((cve) => {
      const node = tpl.content.cloneNode(true);
      const btn = node.querySelector('.cve-row');
      node.querySelector('.cve-severity').classList.add(cve.severity);
      node.querySelector('.cve-id').textContent = cve.cveId;
      node.querySelector('.cve-pkg').textContent = cve.vulnerablePackage;
      node.querySelector('.cve-count').textContent =
        cve.exposedCount === 0 ? 'no exposure' : `${cve.exposedCount} exposed`;
      btn.addEventListener('click', () => selectCve(cve.cveId, btn));
      list.appendChild(node);
    });
  } catch (err) {
    if (err.message !== 'database_unreachable') {
      list.innerHTML = `<p class="path-error">Couldn't load CVEs: ${err.message}</p>`;
    }
  }
}

async function selectCve(cveId, btnEl) {
  document.querySelectorAll('.cve-row').forEach((b) => b.classList.remove('active'));
  if (btnEl) btnEl.classList.add('active');

  const detailEmpty = el('detail-empty');
  const detailContent = el('detail-content');
  detailEmpty.classList.add('hidden');
  detailContent.classList.remove('hidden');
  detailContent.innerHTML = '<p class="path-empty">Tracing blast radius…</p>';

  try {
    const result = await api(`/api/cves/${encodeURIComponent(cveId)}/blast-radius`);
    state.selectedCve = result;
    renderCveDetail(result);
    el('graph-title').textContent = `Blast radius — ${result.cveId}`;
    pulsePropagation(result.vulnerablePackage, result.exposed);
  } catch (err) {
    if (err.message !== 'database_unreachable') {
      detailContent.innerHTML = `<p class="path-error">${err.message}</p>`;
    }
  }
}

function renderCveDetail(result) {
  const content = el('detail-content');
  const exposedRows = result.exposed
    .sort((a, b) => a.hops - b.hops)
    .map((e) => `
      <div class="exposed-row" data-pkg="${escapeAttr(e.name)}">
        <span class="exposed-name">${escapeHtml(e.name)}</span>
        <span class="exposed-meta">
          ${e.owners.length ? e.owners.map((o) => `<span class="owner-badge">${escapeHtml(o)}</span>`).join('') : ''}
          <span class="hop-badge">${e.hops} hop${e.hops === 1 ? '' : 's'}</span>
        </span>
      </div>
    `).join('') || '<p class="pill-empty">Nothing in the graph transitively depends on this package.</p>';

  content.innerHTML = `
    <div class="detail-kicker">${result.severity} · ${result.exposed.length} exposed</div>
    <h3 class="detail-title">${escapeHtml(result.cveId)}</h3>
    <p class="detail-desc">${escapeHtml(result.description)}</p>
    <div class="detail-section-title">Vulnerable package</div>
    <div class="pill-list"><span class="pill">${escapeHtml(result.vulnerablePackage)}</span></div>
    <div class="detail-section-title">Exposed via dependency chain</div>
    <div class="exposed-list">${exposedRows}</div>
  `;

  content.querySelectorAll('.exposed-row').forEach((row) => {
    row.addEventListener('click', () => selectPackage(row.dataset.pkg));
  });
}

// ---------------------------------------------------------------------
// Package detail (from search or graph click)
// ---------------------------------------------------------------------
async function selectPackage(name) {
  const detailEmpty = el('detail-empty');
  const detailContent = el('detail-content');
  detailEmpty.classList.add('hidden');
  detailContent.classList.remove('hidden');
  detailContent.innerHTML = '<p class="path-empty">Loading package…</p>';

  try {
    const pkg = await api(`/api/packages/${encodeURIComponent(name)}`);
    renderPackageDetail(pkg);
    if (state.graph) state.graph.focus(name, 1.6);
  } catch (err) {
    if (err.message !== 'database_unreachable') {
      detailContent.innerHTML = `<p class="path-error">${err.message}</p>`;
    }
  }
}

function renderPackageDetail(pkg) {
  const content = el('detail-content');
  const pills = (arr) => arr.length
    ? arr.map((n) => `<span class="pill">${escapeHtml(n)}</span>`).join('')
    : '<span class="pill-empty">none</span>';

  const cveBadges = pkg.cves.length
    ? pkg.cves.map((c) => `<span class="pill cve-pill"><i class="dot" style="background:${severityColor(c.severity)}"></i>${escapeHtml(c.id)}</span>`).join('')
    : '<span class="pill-empty">no known CVEs</span>';

  content.innerHTML = `
    <div class="detail-kicker">${escapeHtml(pkg.ecosystem)} · v${escapeHtml(pkg.version)}</div>
    <h3 class="detail-title">${escapeHtml(pkg.name)}</h3>
    <div class="detail-section-title">Owned by</div>
    <div class="pill-list">${pkg.owners.length ? pills(pkg.owners) : '<span class="pill-empty">no owning team on file</span>'}</div>
    <div class="detail-section-title">Vulnerabilities</div>
    <div class="pill-list">${cveBadges}</div>
    <div class="detail-section-title">Depends on (${pkg.dependencies.length})</div>
    <div class="pill-list">${pills(pkg.dependencies)}</div>
    <div class="detail-section-title">Depended on by (${pkg.dependents.length})</div>
    <div class="pill-list">${pills(pkg.dependents)}</div>
  `;
}

// ---------------------------------------------------------------------
// Search
// ---------------------------------------------------------------------
let searchDebounce = null;
function setupSearch() {
  const input = el('search-input');
  const results = el('search-results');

  input.addEventListener('input', () => {
    clearTimeout(searchDebounce);
    const term = input.value.trim();
    if (!term) { results.classList.add('hidden'); return; }
    searchDebounce = setTimeout(async () => {
      try {
        const matches = await api(`/api/packages/search?q=${encodeURIComponent(term)}`);
        renderSearchResults(matches);
      } catch (err) {
        if (err.message !== 'database_unreachable') results.classList.add('hidden');
      }
    }, 200);
  });

  document.addEventListener('click', (e) => {
    if (!results.contains(e.target) && e.target !== input) results.classList.add('hidden');
  });
}

function renderSearchResults(matches) {
  const results = el('search-results');
  results.innerHTML = '';
  if (matches.length === 0) {
    results.innerHTML = '<div class="search-empty">No packages match.</div>';
  } else {
    matches.forEach((m) => {
      const row = document.createElement('button');
      row.className = 'search-result-row';
      row.innerHTML = `<span class="search-result-name">${escapeHtml(m.name)}</span><span class="search-result-eco">${escapeHtml(m.ecosystem)}</span>`;
      row.addEventListener('click', () => {
        results.classList.add('hidden');
        el('search-input').value = '';
        selectPackage(m.name);
      });
      results.appendChild(row);
    });
  }
  results.classList.remove('hidden');
}

// ---------------------------------------------------------------------
// View toggle (CVE feed / Path finder)
// ---------------------------------------------------------------------
function setupViewToggle() {
  document.querySelectorAll('.view-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.view-btn').forEach((b) => { b.classList.remove('active'); b.setAttribute('aria-selected', 'false'); });
      btn.classList.add('active');
      btn.setAttribute('aria-selected', 'true');
      const view = btn.dataset.view;
      document.querySelectorAll('.view-pane').forEach((pane) => {
        pane.classList.toggle('hidden', pane.id !== `view-${view}`);
      });
      updateGraphTitle(view);
    });
  });
}

// Keeps the graph panel's heading honest about what's currently traced —
// otherwise it's easy to leave a stale "Blast radius — CVE-X" showing while
// looking at an unrelated tab (e.g. Path finder).
function updateGraphTitle(view) {
  const title = el('graph-title');
  if (!title) return;
  if (view === 'path') {
    title.textContent = 'Path finder';
  } else if (view === 'report') {
    title.textContent = 'Full dependency graph';
  } else {
    title.textContent = state.selectedCve
      ? `Blast radius — ${state.selectedCve.cveId}`
      : 'Full dependency graph';
  }
}

function setupPathFinder() {
  el('path-submit').addEventListener('click', async () => {
    const from = el('path-from').value.trim();
    const to = el('path-to').value.trim();
    const resultEl = el('path-result');
    if (!from || !to) {
      resultEl.innerHTML = '<p class="path-error">Enter both a starting and target package.</p>';
      return;
    }
    resultEl.innerHTML = '<p class="path-empty">Searching…</p>';
    try {
      const data = await api(`/api/paths?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`);
      resultEl.innerHTML = `
        <p class="path-empty">${data.hops} hop${data.hops === 1 ? '' : 's'}</p>
        <div class="path-chain">
          ${data.chain.map((n, i) => `<span class="path-chain-node">${escapeHtml(n)}</span>${i < data.chain.length - 1 ? '<span class="path-chain-arrow">→</span>' : ''}`).join('')}
        </div>
      `;
      if (state.graph) {
        state.graph.pulse(data.chain.map((n, i) => ({ id: n, delayMs: i * 180, color: '#57C7D4' })));
        state.graph.focus(data.chain[0], 1.1);
      }
    } catch (err) {
      if (err.message === 'database_unreachable') return;
      resultEl.innerHTML = err.message.includes('404') || err.message === 'no_path_found'
        ? '<p class="path-error">No dependency path exists between those two packages.</p>'
        : `<p class="path-error">${escapeHtml(err.message)}</p>`;
    }
  });
}

// ---------------------------------------------------------------------
// Report a vulnerability (the one write path in the app)
// ---------------------------------------------------------------------
function setupReportForm() {
  el('report-submit').addEventListener('click', async () => {
    const packageName = el('report-package').value.trim();
    const cveId = el('report-cve-id').value.trim();
    const severity = el('report-severity').value;
    const description = el('report-description').value.trim();
    const resultEl = el('report-result');
    const submitBtn = el('report-submit');

    if (!packageName || !cveId || !description) {
      resultEl.innerHTML = '<p class="path-error">Fill in package, CVE ID, and description.</p>';
      return;
    }

    submitBtn.disabled = true;
    resultEl.innerHTML = '<p class="path-empty">Writing to CognoDB…</p>';

    try {
      const res = await fetch('/api/cves', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ packageName, cveId, severity, description }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || 'Could not add the vulnerability.');

      el('report-package').value = '';
      el('report-cve-id').value = '';
      el('report-description').value = '';
      resultEl.innerHTML = `<p class="path-empty">Added ${escapeHtml(cveId)}. Recomputing blast radius…</p>`;

      await loadGraph();
      await loadCveFeed();

      // Jump to the CVE feed and select the new entry so the updated
      // blast radius is visible immediately — the point of this form.
      document.querySelector('.view-btn[data-view="cves"]').click();
      const newRow = [...document.querySelectorAll('.cve-row')]
        .find((row) => row.querySelector('.cve-id').textContent === cveId);
      if (newRow) selectCve(cveId, newRow);
      resultEl.innerHTML = '';
    } catch (err) {
      resultEl.innerHTML = `<p class="path-error">${escapeHtml(err.message)}</p>`;
    } finally {
      submitBtn.disabled = false;
    }
  });
}

// ---------------------------------------------------------------------
// Utils
// ---------------------------------------------------------------------
function escapeHtml(str) {
  const d = document.createElement('div');
  d.textContent = String(str ?? '');
  return d.innerHTML;
}
function escapeAttr(str) { return escapeHtml(str).replace(/"/g, '&quot;'); }

// ---------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------
(async function init() {
  setupSearch();
  setupViewToggle();
  setupPathFinder();
  setupReportForm();
  const healthy = await checkHealth();
  await loadGraph();
  if (healthy) await loadCveFeed();
  else {
    el('cve-list').innerHTML = '';
  }
  // Poll health quietly so the banner clears itself once the DB recovers.
  setInterval(async () => {
    const wasDown = !state.dbReady;
    const nowUp = await checkHealth();
    if (wasDown && nowUp) {
      await loadGraph();
      await loadCveFeed();
    }
  }, 8000);
})();