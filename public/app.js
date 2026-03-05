// ===== TOOL NAVIGATION =====
const menuItems = document.querySelectorAll('.menu-item');
const toolPanels = document.querySelectorAll('.tool-panel');

const toolCategories = {
    'nmap': 'Reconnaissance', 'whois': 'Reconnaissance', 'dns': 'Reconnaissance', 'headers': 'Reconnaissance',
    'ping': 'Network', 'traceroute': 'Network', 'portscan': 'Network', 'subnet': 'Network', 'ssl': 'Network',
    'image-forensics': 'Forensics', 'hash': 'Forensics'
};

const toolNames = {
    'nmap': 'Nmap Scanner', 'whois': 'WHOIS Lookup', 'dns': 'DNS Lookup', 'headers': 'HTTP Headers',
    'ping': 'Ping', 'traceroute': 'Traceroute', 'portscan': 'Port Scanner', 'subnet': 'Subnet Calculator',
    'ssl': 'SSL Checker', 'image-forensics': 'Image Forensics', 'hash': 'File Hash'
};

menuItems.forEach(item => {
    item.addEventListener('click', () => {
        const tool = item.dataset.tool;

        // Update active states
        menuItems.forEach(i => i.classList.remove('active'));
        item.classList.add('active');

        toolPanels.forEach(p => p.classList.remove('active'));
        document.getElementById(`tool-${tool}`).classList.add('active');

        // Update breadcrumb
        document.getElementById('current-category').textContent = toolCategories[tool] || '';
        document.getElementById('current-tool-name').textContent = toolNames[tool] || '';

        // Close sidebar on mobile
        if (window.innerWidth <= 768) {
            document.getElementById('sidebar').classList.remove('open');
        }
    });
});

// ===== SIDEBAR TOGGLE =====
function toggleSidebar() {
    document.getElementById('sidebar').classList.toggle('open');
}

// ===== CLOCK =====
function updateClock() {
    const now = new Date();
    document.getElementById('clock').textContent = now.toLocaleTimeString('en-US', {
        hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit'
    }) + ' | ' + now.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
}
setInterval(updateClock, 1000);
updateClock();

// ===== OUTPUT HELPERS =====
function showLoading() {
    document.getElementById('loading').classList.add('active');
}

function hideLoading() {
    document.getElementById('loading').classList.remove('active');
}

function displayOutput(command, result, isError = false) {
    const output = document.getElementById('output');
    const timestamp = new Date().toLocaleString();

    output.innerHTML = `<span class="output-timestamp">⏱ ${timestamp}</span>` +
        `<span class="output-cmd">$ ${command}</span>\n\n` +
        `<span class="${isError ? 'output-error' : 'output-result'}">${escapeHtml(result)}</span>`;

    output.scrollTop = output.scrollHeight;
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function copyOutput() {
    const output = document.getElementById('output').innerText;
    navigator.clipboard.writeText(output).then(() => {
        showToast('Copied to clipboard!');
    });
}

function clearOutput() {
    document.getElementById('output').innerHTML = '<span class="output-result" style="color: var(--text-muted)">Output cleared. Select a tool and run a command.</span>';
}

function downloadOutput() {
    const output = document.getElementById('output').innerText;
    const blob = new Blob([output], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cybersec-output-${Date.now()}.txt`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Download started!');
}

function showToast(message) {
    const toast = document.createElement('div');
    toast.style.cssText = `
        position: fixed; bottom: 24px; right: 24px; padding: 12px 24px;
        background: var(--accent); color: #000; font-weight: 600; border-radius: 8px;
        font-size: 13px; z-index: 10000; animation: fadeIn 0.3s ease;
    `;
    toast.textContent = message;
    document.body.appendChild(toast);
    setTimeout(() => toast.remove(), 2500);
}

function updateFileName(inputId, nameId) {
    const input = document.getElementById(inputId);
    const nameEl = document.getElementById(nameId);
    if (input.files.length > 0) {
        nameEl.textContent = `📎 ${input.files[0].name} (${(input.files[0].size / 1024).toFixed(1)} KB)`;
    }
}

// ===== API CALL HELPER =====
async function apiCall(endpoint, body) {
    showLoading();
    try {
        const res = await fetch(`/api/${endpoint}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body)
        });
        const data = await res.json();
        return data;
    } catch (err) {
        return { result: `Request failed: ${err.message}`, error: true };
    } finally {
        hideLoading();
    }
}

async function apiCallFile(endpoint, formData) {
    showLoading();
    try {
        const res = await fetch(`/api/${endpoint}`, {
            method: 'POST',
            body: formData
        });
        const data = await res.json();
        return data;
    } catch (err) {
        return { result: `Request failed: ${err.message}`, error: true };
    } finally {
        hideLoading();
    }
}

// ===== TOOL FUNCTIONS =====

async function runNmap() {
    const target = document.getElementById('nmap-target').value.trim();
    if (!target) return showToast('Enter a target!');
    const scanType = document.getElementById('nmap-scantype').value;
    const data = await apiCall('nmap', { target, scanType });
    displayOutput(`nmap [${scanType}] ${target}`, data.result, data.error);
}

async function runWhois() {
    const target = document.getElementById('whois-target').value.trim();
    if (!target) return showToast('Enter a domain or IP!');
    const data = await apiCall('whois', { target });
    displayOutput(`whois ${target}`, data.result, data.error);
}

async function runDNS() {
    const target = document.getElementById('dns-target').value.trim();
    if (!target) return showToast('Enter a domain!');
    const recordType = document.getElementById('dns-type').value;
    const data = await apiCall('dns', { target, recordType });
    displayOutput(`nslookup -type=${recordType} ${target}`, data.result, data.error);
}

async function runHeaders() {
    const target = document.getElementById('headers-target').value.trim();
    if (!target) return showToast('Enter a URL!');
    const data = await apiCall('headers', { target });
    displayOutput(`HTTP Headers: ${target}`, data.result, data.error);
}

async function runPing() {
    const target = document.getElementById('ping-target').value.trim();
    if (!target) return showToast('Enter a host!');
    const count = document.getElementById('ping-count').value;
    const data = await apiCall('ping', { target, count });
    displayOutput(`ping -n ${count} ${target}`, data.result, data.error);
}

async function runTraceroute() {
    const target = document.getElementById('traceroute-target').value.trim();
    if (!target) return showToast('Enter a host!');
    const data = await apiCall('traceroute', { target });
    displayOutput(`tracert ${target}`, data.result, data.error);
}

async function runPortScan() {
    const target = document.getElementById('portscan-target').value.trim();
    if (!target) return showToast('Enter a host!');
    const startPort = document.getElementById('portscan-start').value;
    const endPort = document.getElementById('portscan-end').value;
    const data = await apiCall('portscan', { target, startPort, endPort });
    displayOutput(`portscan ${target} ${startPort}-${endPort}`, data.result, data.error);
}

async function runSubnet() {
    const ip = document.getElementById('subnet-ip').value.trim();
    if (!ip) return showToast('Enter an IP address!');
    const cidr = document.getElementById('subnet-cidr').value;
    const data = await apiCall('subnet', { ip, cidr });
    displayOutput(`subnet ${ip}/${cidr}`, data.result, data.error);
}

async function runSSL() {
    const target = document.getElementById('ssl-target').value.trim();
    if (!target) return showToast('Enter a hostname!');
    const data = await apiCall('ssl', { target });
    displayOutput(`ssl-check ${target}`, data.result, data.error);
}

async function runImageForensics() {
    const input = document.getElementById('image-input');
    if (!input.files.length) return showToast('Upload an image first!');
    const formData = new FormData();
    formData.append('image', input.files[0]);
    const data = await apiCallFile('image-forensics', formData);
    displayOutput(`image-forensics ${input.files[0].name}`, data.result, data.error);
}

async function runHash() {
    const input = document.getElementById('hash-input');
    if (!input.files.length) return showToast('Upload a file first!');
    const formData = new FormData();
    formData.append('file', input.files[0]);
    const data = await apiCallFile('hash', formData);
    displayOutput(`hash ${input.files[0].name}`, data.result, data.error);
}

// ===== KEYBOARD SHORTCUTS =====
document.addEventListener('keydown', (e) => {
    // Enter to run in focused tool
    if (e.key === 'Enter' && e.target.tagName === 'INPUT' && e.target.type !== 'file') {
        const activePanel = document.querySelector('.tool-panel.active');
        if (activePanel) {
            const btn = activePanel.querySelector('.run-btn');
            if (btn) btn.click();
        }
    }
});

// ===== DRAG AND DROP =====
['image-drop-zone', 'hash-drop-zone'].forEach(id => {
    const zone = document.getElementById(id);
    if (!zone) return;

    ['dragenter', 'dragover'].forEach(evt => {
        zone.addEventListener(evt, (e) => {
            e.preventDefault();
            zone.style.borderColor = 'var(--accent)';
            zone.style.background = 'rgba(0, 255, 136, 0.1)';
        });
    });

    ['dragleave', 'drop'].forEach(evt => {
        zone.addEventListener(evt, (e) => {
            e.preventDefault();
            zone.style.borderColor = '';
            zone.style.background = '';
        });
    });

    zone.addEventListener('drop', (e) => {
        const input = zone.querySelector('input[type="file"]');
        if (e.dataTransfer.files.length) {
            input.files = e.dataTransfer.files;
            const nameId = id === 'image-drop-zone' ? 'image-file-name' : 'hash-file-name';
            const inputId = id === 'image-drop-zone' ? 'image-input' : 'hash-input';
            updateFileName(inputId, nameId);
        }
    });
});
