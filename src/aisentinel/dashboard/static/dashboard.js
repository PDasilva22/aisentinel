// AISentinel Dashboard — JavaScript

const API_BASE = '';

async function runScan() {
    const scanType = document.getElementById('scan-type').value;
    const target = document.getElementById('scan-target').value.trim();
    const resultDiv = document.getElementById('scan-result');

    if (!target) {
        resultDiv.innerHTML = '<div class="error">Please enter a target</div>';
        resultDiv.style.display = 'block';
        return;
    }

    resultDiv.innerHTML = '<div class="loading">⏳ Scanning...</div>';
    resultDiv.style.display = 'block';

    try {
        const isPrompt = scanType === 'redteam' || (!target.startsWith('/') && !target.startsWith('.'));
        const body = isPrompt
            ? { prompt: target, scan_type: scanType }
            : { target: target, scan_type: scanType };

        const response = await fetch(`${API_BASE}/api/scan`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
        });

        const data = await response.json();
        displayResult(data, scanType);
        loadHistory();
        loadStats();
    } catch (err) {
        resultDiv.innerHTML = `<div class="error">❌ Error: ${err.message}</div>`;
    }
}

function displayResult(data, scanType) {
    const resultDiv = document.getElementById('scan-result');
    const riskColor = data.risk_score >= 0.7 ? '#ea4335' : data.risk_score >= 0.4 ? '#fbbc04' : '#34a853';

    let html = `
        <div class="result-header">
            <h3>Scan Results</h3>
            <span class="badge" style="background:${riskColor}">${(data.risk_score * 100).toFixed(0)}% risk</span>
        </div>
        <div class="result-meta">
            <span>Target: <code>${data.target}</code></span>
            <span>Type: ${data.scan_type}</span>
            <span>Time: ${data.timestamp}</span>
        </div>
        <div class="severity-grid">
            <div class="sev critical">🔴 ${data.critical} Critical</div>
            <div class="sev high">🟠 ${data.high} High</div>
            <div class="sev medium">🟡 ${data.medium} Medium</div>
            <div class="sev low">🟢 ${data.low} Low</div>
        </div>
    `;

    if (scanType === 'compliance' && data.results?.compliance_report) {
        const report = data.results.compliance_report;
        html += `<div class="compliance-score">Compliance Score: ${report.compliance_score}%</div>`;
    }

    resultDiv.innerHTML = html;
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
            const riskColor = s.risk_score >= 0.7 ? '#ea4335' : s.risk_score >= 0.4 ? '#fbbc04' : '#34a853';
            const typeIcon = { scan: '🔍', redteam: '🔴', compliance: '📋' }[s.scan_type] || '🔍';
            return `
                <div class="history-item">
                    <span class="type-icon">${typeIcon}</span>
                    <span class="target">${s.target}</span>
                    <span class="findings">${s.findings_count} findings</span>
                    <span class="risk" style="color:${riskColor}">${(s.risk_score * 100).toFixed(0)}%</span>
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
