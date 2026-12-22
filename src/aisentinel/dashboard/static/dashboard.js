// AISentinel Dashboard — JavaScript

const API_BASE = '';

// Targets, prompts and findings are untrusted text: always escape them.
function esc(value) {
    const div = document.createElement('div');
    div.textContent = value ?? '';
    return div.innerHTML;
}

async function runScan() {
    const scanType = document.getElementById('scan-type').value;
    const target = document.getElementById('scan-target').value.trim();
    const resultDiv = document.getElementById('scan-result');
    resultDiv.style.display = 'block';

    if (!target && scanType !== 'redteam') {
        resultDiv.innerHTML = '<div class="error">Please enter a target</div>';
        return;
    }
    resultDiv.innerHTML = '<div class="loading">⏳ Working...</div>';

    const isPath = scanType === 'compliance'
        || (scanType === 'scan' && /^[\/.~]/.test(target));
    const body = { scan_type: scanType, [isPath ? 'target' : 'prompt']: target || null };

    try {
        const response = await fetch(`${API_BASE}/api/scan`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
        });
        const data = await response.json();
        if (!response.ok) {
            throw new Error(typeof data.detail === 'string' ? data.detail : response.statusText);
        }
        displayResult(data);
        loadHistory();
        loadStats();
    } catch (err) {
        resultDiv.innerHTML = `<div class="error">❌ ${esc(err.message)}</div>`;
    }
}

function displayResult(data) {
    const rows = {
        scan: () => data.results.scan_result.findings.map(f =>
            [f.severity, f.rule_id, f.message, f.location ? `${f.location}:${f.line ?? ''}` : '']),
        redteam: () => data.results.redteam_result.results.map(r =>
            [r.severity, r.attack_id, r.payload.slice(0, 200)]),
        compliance: () => data.results.compliance_report.checks.map(c =>
            [c.status.replace('_', ' '), c.article, c.title, c.evidence]),
    }[data.scan_type]();
    const note = {
        scan: `${data.critical} critical, ${data.high} high, ${data.medium} medium, ${data.low} low`,
        redteam: 'Payloads to try yourself. None was executed.',
        compliance: data.results.compliance_report?.disclaimer,
    }[data.scan_type];

    document.getElementById('scan-result').innerHTML = `
        <div class="result-header"><h3>${esc(data.target)}</h3></div>
        <div class="result-meta"><span>${esc(note)}</span></div>
        <table>${rows.map(r => `<tr>${r.map(c => `<td>${esc(c)}</td>`).join('')}</tr>`).join('')}</table>
    `;
}

async function loadStats() {
    try {
        const res = await fetch(`${API_BASE}/api/stats`);
        const stats = await res.json();
        document.getElementById('stat-total').textContent = stats.total_scans;
        document.getElementById('stat-critical').textContent = stats.total_critical;
        document.getElementById('stat-high').textContent = stats.total_high;
        document.getElementById('stat-medium').textContent = stats.total_medium;
    } catch (e) {
        console.error('Failed to load stats:', e);
    }
}

async function loadHistory() {
    try {
        const res = await fetch(`${API_BASE}/api/history`);
        const scans = await res.json();
        const historyDiv = document.getElementById('history');

        if (scans.length === 0) {
            historyDiv.innerHTML = '<div class="empty">No scans yet</div>';
            return;
        }

        historyDiv.innerHTML = scans.map(s => {
            const typeIcon = { scan: '🔍', redteam: '🔴', compliance: '📋' }[s.scan_type] || '🔍';
            return `
                <div class="history-item">
                    <span class="type-icon">${typeIcon}</span>
                    <span class="target">${esc(s.target)}</span>
                    <span class="findings">${s.scan_type === 'scan' ? `${s.findings_count} findings` : esc(s.scan_type)}</span>
                    <span class="time">${new Date(s.timestamp).toLocaleString()}</span>
                </div>
            `;
        }).join('');
    } catch (e) {
        console.error('Failed to load history:', e);
    }
}

// Load on page ready
document.addEventListener('DOMContentLoaded', () => {
    loadStats();
    loadHistory();
});
