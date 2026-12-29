const $ = (id) => document.getElementById(id);
const api = () => $('api').value.replace(/\/$/, '');
let scanReports = [];

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (character) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[character]));
}

async function request(path, options) {
  const response = await fetch(`${api()}${path}`, options);
  if (!response.ok) throw new Error(await response.text());
  return response.json();
}

async function refresh() {
  try {
    await request('/health');
    $('health').textContent = 'API online'; $('health').style.color = '#75d9ae'; $('health').style.borderColor = '#75d9ae';
    const data = await request('/v1/scans'); scanReports = data.scans || [];
    $('scan-count').textContent = scanReports.length;
    $('finding-count').textContent = scanReports.reduce((sum, scan) => sum + scan.findings, 0);
    const highestRisk = Math.max(0, ...scanReports.map(scan => scan.riskScore));
    $('risk-score').textContent = highestRisk;
    $('readiness-score').textContent = Math.max(0, 100 - highestRisk);
    renderScans();
  } catch (error) { $('health').textContent = 'API offline'; $('message').textContent = error.message; }
}

function renderScans() {
  if (!scanReports.length) { $('scans').className = 'empty'; $('scans').textContent = 'No scans yet.'; return; }
  $('scans').className = ''; $('scans').innerHTML = `<table><thead><tr><th>Asset</th><th>Findings</th><th>Risk</th><th></th></tr></thead><tbody>${scanReports.map(scan => `<tr><td>${escapeHtml(scan.asset || 'Unknown')}</td><td>${Number(scan.findings) || 0}</td><td class="risk">${Number(scan.riskScore) || 0}</td><td><button data-scan-id="${escapeHtml(scan.scanId)}">Inspect</button></td></tr>`).join('')}</tbody></table>`;
  $('scans').querySelectorAll('[data-scan-id]').forEach((button) => button.addEventListener('click', () => showScan(button.dataset.scanId)));
}

async function showScan(id) {
  const report = await request(`/v1/scans/${encodeURIComponent(id)}`); const extension = report['x-cryptobom-guard'] || {}; const findings = extension.findings || [];
  $('selected-asset').textContent = report.metadata?.component?.name || '';
  $('quantum-count').textContent = findings.filter(f => f.quantum_vulnerable).length;
  $('findings').innerHTML = findings.length ? `<table><thead><tr><th>Algorithm</th><th>Severity</th><th>Location</th><th>Recommendation</th></tr></thead><tbody>${findings.map(f => `<tr><td>${escapeHtml(f.algorithm)}</td><td class="${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</td><td>${escapeHtml(f.source)}:${Number(f.line) || 0}</td><td>${escapeHtml(f.recommendation)}</td></tr>`).join('')}</tbody></table>` : '<div class="empty">No findings.</div>';
  renderGraph(findings);
}

function renderGraph(findings) {
  if (!findings.length) { $('dependency-graph').className = 'empty'; $('dependency-graph').textContent = 'No cryptographic dependencies found.'; return; }
  const algorithms = [...new Set(findings.map(f => f.algorithm))];
  const width = Math.max(420, algorithms.length * 130); const height = 170;
  const nodes = algorithms.map((algorithm, index) => {
    const x = algorithms.length === 1 ? width / 2 : 60 + index * ((width - 120) / (algorithms.length - 1));
    const count = findings.filter(f => f.algorithm === algorithm).length;
    return `<g><circle cx="${x}" cy="85" r="28" class="graph-node"></circle><text x="${x}" y="80" text-anchor="middle">${escapeHtml(algorithm)}</text><text x="${x}" y="98" text-anchor="middle" class="graph-count">${count}</text></g>`;
  }).join('');
  $('dependency-graph').className = 'graph-wrap'; $('dependency-graph').innerHTML = `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Cryptographic dependency graph"><line x1="40" y1="85" x2="${width - 40}" y2="85" class="graph-line"></line>${nodes}</svg>`;
}

$('refresh').addEventListener('click', refresh);
$('scan').addEventListener('click', async () => { $('message').textContent = 'Scanning...'; try { await request('/v1/scans', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({path: $('path').value}) }); $('message').textContent = 'Scan complete'; await refresh(); } catch (error) { $('message').textContent = error.message; } });
refresh();
