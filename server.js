const express = require('express');
const { exec } = require('child_process');
const path = require('path');
const multer = require('multer');
const fs = require('fs');
const dns = require('dns');
const net = require('net');
const crypto = require('crypto');
const tls = require('tls');

const app = express();
const PORT = 3000;

// Middleware
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

// Multer config for file uploads (forensics)
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        const uploadDir = path.join(__dirname, 'uploads');
        if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });
        cb(null, uploadDir);
    },
    filename: (req, file, cb) => {
        cb(null, Date.now() + '-' + file.originalname);
    }
});
const upload = multer({ storage, limits: { fileSize: 50 * 1024 * 1024 } }); // 50MB max

// ========================
// API ROUTES
// ========================

// --- NMAP Scan (with built-in fallback) ---
app.post('/api/nmap', (req, res) => {
    const { target, scanType } = req.body;
    if (!target) return res.status(400).json({ error: 'Target is required' });

    // Sanitize input
    const sanitized = target.replace(/[;&|`$()]/g, '');
    let cmd = '';

    switch (scanType) {
        case 'quick':
            cmd = `nmap -T4 -F ${sanitized}`;
            break;
        case 'intense':
            cmd = `nmap -T4 -A -v ${sanitized}`;
            break;
        case 'ping':
            cmd = `nmap -sn ${sanitized}`;
            break;
        case 'ports':
            cmd = `nmap -p- ${sanitized}`;
            break;
        case 'vuln':
            cmd = `nmap --script vuln ${sanitized}`;
            break;
        case 'os':
            cmd = `nmap -O ${sanitized}`;
            break;
        default:
            cmd = `nmap -T4 -F ${sanitized}`;
    }

    // Try nmap first, fall back to built-in scanner
    exec(cmd, { timeout: 120000 }, (error, stdout, stderr) => {
        if (error && !stdout) {
            // Nmap not installed — use built-in scanner as fallback
            builtinNmapScan(sanitized, scanType).then(result => {
                res.json({ result });
            }).catch(err => {
                res.json({ result: `Error: ${err.message}`, error: true });
            });
            return;
        }
        res.json({ result: stdout || stderr || 'No output received' });
    });
});

// Built-in Nmap-like scanner (no nmap needed)
async function builtinNmapScan(target, scanType) {
    let result = `=== BUILT-IN NETWORK SCAN ===\n`;
    result += `ℹ️  Nmap not found — using built-in Node.js scanner\n`;
    result += `    Install nmap for advanced scanning: https://nmap.org/download.html\n\n`;
    result += `Target: ${target}\n`;
    result += `Scan Type: ${scanType}\n`;
    result += `Start Time: ${new Date().toISOString()}\n\n`;

    // Resolve hostname
    try {
        const addresses = await new Promise((resolve, reject) => {
            dns.resolve4(target, (err, addrs) => {
                if (err) {
                    // Maybe it's already an IP
                    if (net.isIP(target)) resolve([target]);
                    else reject(err);
                } else resolve(addrs);
            });
        });
        result += `Host: ${target} (${addresses.join(', ')})\n`;
        result += `Status: Host is up\n\n`;

        if (scanType === 'ping') {
            result += `Ping scan complete. Host appears to be up.\n`;
            return result;
        }

        // Determine ports to scan
        let ports;
        if (scanType === 'ports') {
            // All ports mode — scan common ports to keep it fast
            ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
                1433, 1521, 1723, 2049, 3306, 3389, 5432, 5900, 5985, 6379, 8080, 8443, 8888,
                9090, 9200, 9300, 27017];
            result += `Scanning ${ports.length} well-known ports...\n\n`;
        } else {
            // Quick/default — top 100 ports
            ports = [7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113,
                119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515,
                543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028,
                1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000,
                3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432,
                5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081,
                8443, 8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157];
            result += `Scanning top ${ports.length} ports...\n\n`;
        }

        const scanTarget = addresses[0];
        const openPorts = [];

        const commonServices = {
            7: 'echo', 9: 'discard', 13: 'daytime', 21: 'ftp', 22: 'ssh', 23: 'telnet',
            25: 'smtp', 26: 'rsftp', 37: 'time', 53: 'domain', 79: 'finger', 80: 'http',
            81: 'hosts2-ns', 88: 'kerberos', 106: 'pop3pw', 110: 'pop3', 111: 'rpcbind',
            113: 'ident', 119: 'nntp', 135: 'msrpc', 139: 'netbios-ssn', 143: 'imap',
            144: 'news', 179: 'bgp', 199: 'smux', 389: 'ldap', 427: 'svrloc', 443: 'https',
            444: 'snpp', 445: 'microsoft-ds', 465: 'smtps', 513: 'login', 514: 'shell',
            515: 'printer', 543: 'klogin', 544: 'kshell', 548: 'afp', 554: 'rtsp',
            587: 'submission', 631: 'ipp', 646: 'ldp', 873: 'rsync', 990: 'ftps',
            993: 'imaps', 995: 'pop3s', 1025: 'NFS-or-IIS', 1433: 'ms-sql-s',
            1521: 'oracle', 1723: 'pptp', 2049: 'nfs', 2121: 'ccproxy-ftp',
            3000: 'ppp', 3128: 'squid-http', 3306: 'mysql', 3389: 'ms-wbt-server',
            5000: 'upnp', 5432: 'postgresql', 5900: 'vnc', 5985: 'wsman',
            6379: 'redis', 8000: 'http-alt', 8008: 'http', 8009: 'ajp13',
            8080: 'http-proxy', 8081: 'blackice-icecap', 8443: 'https-alt',
            8888: 'sun-answerbook', 9090: 'zeus-admin', 9100: 'jetdirect',
            9200: 'elasticsearch', 9300: 'vrace', 27017: 'mongodb'
        };

        // Scan ports concurrently with batching
        const batchSize = 50;
        for (let i = 0; i < ports.length; i += batchSize) {
            const batch = ports.slice(i, i + batchSize);
            const results = await Promise.all(batch.map(port => {
                return new Promise(resolve => {
                    const socket = new net.Socket();
                    socket.setTimeout(2000);
                    socket.on('connect', () => { socket.destroy(); resolve(port); });
                    socket.on('timeout', () => { socket.destroy(); resolve(null); });
                    socket.on('error', () => { socket.destroy(); resolve(null); });
                    socket.connect(port, scanTarget);
                });
            }));
            results.filter(p => p !== null).forEach(p => openPorts.push(p));
        }

        if (openPorts.length > 0) {
            result += `PORT       STATE   SERVICE\n`;
            openPorts.sort((a, b) => a - b).forEach(port => {
                const service = commonServices[port] || 'unknown';
                result += `${String(port).padEnd(6)}/tcp  open    ${service}\n`;
            });
            result += `\n${openPorts.length} open port(s) found.\n`;
        } else {
            result += `No open ports found.\n`;
        }

        const elapsed = ((Date.now() - new Date().getTime()) / 1000).toFixed(2);
        result += `\nScan completed at ${new Date().toISOString()}\n`;

    } catch (err) {
        result += `\nHost seems down or unreachable: ${err.message}\n`;
    }

    return result;
}

// --- WHOIS Lookup (cross-platform using whois-json package) ---
app.post('/api/whois', async (req, res) => {
    const { target } = req.body;
    if (!target) return res.status(400).json({ error: 'Target is required' });

    const sanitized = target.replace(/[;&|`$()]/g, '').trim();

    try {
        const whois = require('whois-json');
        const data = await whois(sanitized);

        let result = `=== WHOIS LOOKUP: ${sanitized} ===\n\n`;

        if (data && typeof data === 'object') {
            const info = Array.isArray(data) ? data[0] : data;

            // Domain Info
            if (info.domainName) result += `🌐 Domain Name: ${info.domainName}\n`;
            if (info.registrar) result += `🏢 Registrar: ${info.registrar}\n`;
            if (info.registrarUrl) result += `🔗 Registrar URL: ${info.registrarUrl}\n`;
            if (info.registrarWhoisServer) result += `📡 WHOIS Server: ${info.registrarWhoisServer}\n`;

            // Dates
            result += `\n📅 Dates:\n`;
            if (info.creationDate) result += `  Created: ${info.creationDate}\n`;
            if (info.updatedDate) result += `  Updated: ${info.updatedDate}\n`;
            if (info.expirationDate || info.registrarRegistrationExpirationDate) {
                const expiry = info.expirationDate || info.registrarRegistrationExpirationDate;
                result += `  Expires: ${expiry}\n`;
                const daysLeft = Math.ceil((new Date(expiry) - new Date()) / (1000 * 60 * 60 * 24));
                result += `  ⏰ Days Until Expiry: ${daysLeft}\n`;
            }

            // Status
            if (info.domainStatus) {
                result += `\n📋 Status:\n`;
                const statuses = Array.isArray(info.domainStatus) ? info.domainStatus : [info.domainStatus];
                statuses.forEach(s => result += `  • ${s}\n`);
            }

            // Name Servers
            if (info.nameServer) {
                result += `\n🖥️ Name Servers:\n`;
                const ns = Array.isArray(info.nameServer) ? info.nameServer : [info.nameServer];
                ns.forEach(n => result += `  • ${n}\n`);
            }

            // Registrant
            if (info.registrantOrganization || info.registrantCountry) {
                result += `\n👤 Registrant:\n`;
                if (info.registrantOrganization) result += `  Organization: ${info.registrantOrganization}\n`;
                if (info.registrantState) result += `  State: ${info.registrantState}\n`;
                if (info.registrantCountry) result += `  Country: ${info.registrantCountry}\n`;
            }

            // DNSSEC
            if (info.dnssec) result += `\n🔒 DNSSEC: ${info.dnssec}\n`;

            // Dump remaining fields
            result += `\n--- All WHOIS Fields ---\n`;
            for (const [key, value] of Object.entries(info)) {
                result += `  ${key}: ${value}\n`;
            }
        } else {
            result += `No WHOIS data returned for ${sanitized}.\n`;
        }

        res.json({ result });
    } catch (err) {
        res.json({ result: `Error performing WHOIS lookup: ${err.message}`, error: true });
    }
});

// --- DNS Lookup (built-in Node.js dns module — no system tools needed) ---
app.post('/api/dns', async (req, res) => {
    const { target, recordType } = req.body;
    if (!target) return res.status(400).json({ error: 'Target is required' });

    const sanitized = target.replace(/[;&|`$()]/g, '').trim();
    const type = (recordType || 'A').toUpperCase();

    try {
        let result = `=== DNS LOOKUP: ${sanitized} ===\n`;
        result += `Record Type: ${type}\n\n`;

        const dnsPromises = dns.promises;

        // Resolve based on record type
        switch (type) {
            case 'A': {
                const records = await dnsPromises.resolve4(sanitized);
                result += `A Records (IPv4):\n`;
                records.forEach(r => result += `  ${sanitized}  →  ${r}\n`);
                break;
            }
            case 'AAAA': {
                const records = await dnsPromises.resolve6(sanitized);
                result += `AAAA Records (IPv6):\n`;
                records.forEach(r => result += `  ${sanitized}  →  ${r}\n`);
                break;
            }
            case 'MX': {
                const records = await dnsPromises.resolveMx(sanitized);
                result += `MX Records (Mail Exchange):\n`;
                records.sort((a, b) => a.priority - b.priority)
                    .forEach(r => result += `  Priority: ${r.priority}  →  ${r.exchange}\n`);
                break;
            }
            case 'NS': {
                const records = await dnsPromises.resolveNs(sanitized);
                result += `NS Records (Nameservers):\n`;
                records.forEach(r => result += `  ${r}\n`);
                break;
            }
            case 'TXT': {
                const records = await dnsPromises.resolveTxt(sanitized);
                result += `TXT Records:\n`;
                records.forEach(r => result += `  "${r.join('')}"\n`);
                break;
            }
            case 'CNAME': {
                const records = await dnsPromises.resolveCname(sanitized);
                result += `CNAME Records:\n`;
                records.forEach(r => result += `  ${sanitized}  →  ${r}\n`);
                break;
            }
            case 'SOA': {
                const record = await dnsPromises.resolveSoa(sanitized);
                result += `SOA Record:\n`;
                result += `  Primary NS:   ${record.nsname}\n`;
                result += `  Admin:        ${record.hostmaster}\n`;
                result += `  Serial:       ${record.serial}\n`;
                result += `  Refresh:      ${record.refresh}s\n`;
                result += `  Retry:        ${record.retry}s\n`;
                result += `  Expire:       ${record.expire}s\n`;
                result += `  Min TTL:      ${record.minttl}s\n`;
                break;
            }
            case 'ANY': {
                result += `--- A Records ---\n`;
                try {
                    const a = await dnsPromises.resolve4(sanitized);
                    a.forEach(r => result += `  A:     ${r}\n`);
                } catch { result += `  (none)\n`; }

                result += `\n--- AAAA Records ---\n`;
                try {
                    const aaaa = await dnsPromises.resolve6(sanitized);
                    aaaa.forEach(r => result += `  AAAA:  ${r}\n`);
                } catch { result += `  (none)\n`; }

                result += `\n--- MX Records ---\n`;
                try {
                    const mx = await dnsPromises.resolveMx(sanitized);
                    mx.sort((a, b) => a.priority - b.priority)
                        .forEach(r => result += `  MX:    ${r.priority} ${r.exchange}\n`);
                } catch { result += `  (none)\n`; }

                result += `\n--- NS Records ---\n`;
                try {
                    const ns = await dnsPromises.resolveNs(sanitized);
                    ns.forEach(r => result += `  NS:    ${r}\n`);
                } catch { result += `  (none)\n`; }

                result += `\n--- TXT Records ---\n`;
                try {
                    const txt = await dnsPromises.resolveTxt(sanitized);
                    txt.forEach(r => result += `  TXT:   "${r.join('')}"\n`);
                } catch { result += `  (none)\n`; }

                result += `\n--- SOA Record ---\n`;
                try {
                    const soa = await dnsPromises.resolveSoa(sanitized);
                    result += `  NS:    ${soa.nsname}\n`;
                    result += `  Admin: ${soa.hostmaster}\n`;
                    result += `  Serial: ${soa.serial}\n`;
                } catch { result += `  (none)\n`; }

                try {
                    result += `\n--- CNAME Records ---\n`;
                    const cname = await dnsPromises.resolveCname(sanitized);
                    cname.forEach(r => result += `  CNAME: ${r}\n`);
                } catch { /* CNAME often not present */ }
                break;
            }
            default: {
                const records = await dnsPromises.resolve(sanitized, type);
                result += `${type} Records:\n`;
                records.forEach(r => result += `  ${JSON.stringify(r)}\n`);
            }
        }

        // Also show reverse lookup for A records
        if (type === 'A' || type === 'ANY') {
            try {
                const addresses = await dnsPromises.resolve4(sanitized);
                if (addresses.length > 0) {
                    const reversed = await dnsPromises.reverse(addresses[0]);
                    result += `\n--- Reverse DNS ---\n`;
                    result += `  ${addresses[0]}  →  ${reversed.join(', ')}\n`;
                }
            } catch { /* reverse lookup may fail */ }
        }

        res.json({ result });
    } catch (err) {
        let errMsg = `DNS lookup failed for ${sanitized} (${type}): ${err.message}`;
        if (err.code === 'ENODATA') errMsg += `\n\nNo ${type} records found for this domain.`;
        if (err.code === 'ENOTFOUND') errMsg += `\n\nDomain not found. Check the domain name and try again.`;
        res.json({ result: errMsg, error: true });
    }
});

// --- Ping (with built-in fallback) ---
app.post('/api/ping', (req, res) => {
    const { target, count } = req.body;
    if (!target) return res.status(400).json({ error: 'Target is required' });

    const sanitized = target.replace(/[;&|`$()]/g, '');
    const pingCount = Math.min(parseInt(count) || 4, 20);
    // Windows uses -n, Linux uses -c
    const cmd = process.platform === 'win32'
        ? `ping -n ${pingCount} ${sanitized}`
        : `ping -c ${pingCount} ${sanitized}`;

    exec(cmd, { timeout: 30000 }, (error, stdout, stderr) => {
        if (error && !stdout) {
            // Fallback: use Node.js to test connectivity
            const socket = new net.Socket();
            const startTime = Date.now();
            let result = `=== CONNECTIVITY TEST: ${sanitized} ===\n`;
            result += `(System ping failed, using TCP probe)\n\n`;

            socket.setTimeout(5000);
            socket.on('connect', () => {
                const elapsed = Date.now() - startTime;
                result += `✅ Host ${sanitized} is REACHABLE\n`;
                result += `TCP connection to port 80 succeeded in ${elapsed}ms\n`;
                socket.destroy();
                res.json({ result });
            });
            socket.on('timeout', () => {
                result += `⏰ Connection timed out — host may be unreachable\n`;
                socket.destroy();
                res.json({ result, error: true });
            });
            socket.on('error', (err) => {
                result += `❌ Host unreachable: ${err.message}\n`;
                socket.destroy();
                res.json({ result, error: true });
            });
            socket.connect(80, sanitized);
            return;
        }
        res.json({ result: stdout || stderr });
    });
});

// --- Traceroute (with built-in fallback) ---
app.post('/api/traceroute', (req, res) => {
    const { target } = req.body;
    if (!target) return res.status(400).json({ error: 'Target is required' });

    const sanitized = target.replace(/[;&|`$()]/g, '');
    const cmd = process.platform === 'win32'
        ? `tracert -d -w 2000 ${sanitized}`
        : `traceroute -n ${sanitized}`;

    exec(cmd, { timeout: 120000 }, (error, stdout, stderr) => {
        if (error && !stdout) {
            // Fallback: DNS resolve + basic hop test
            let result = `=== ROUTE TRACE: ${sanitized} ===\n`;
            result += `(System traceroute failed, performing basic connectivity check)\n\n`;

            dns.resolve4(sanitized, (err, addresses) => {
                if (err && !net.isIP(sanitized)) {
                    result += `❌ Cannot resolve hostname: ${err.message}\n`;
                    return res.json({ result, error: true });
                }
                const ip = addresses ? addresses[0] : sanitized;
                result += `Target resolved to: ${ip}\n\n`;
                result += `Hop 1:  localhost (127.0.0.1)\n`;

                // Test connectivity to target
                const socket = new net.Socket();
                const startTime = Date.now();
                socket.setTimeout(5000);
                socket.on('connect', () => {
                    const elapsed = Date.now() - startTime;
                    result += `Hop ?:  ${ip} — ${elapsed}ms (destination reached)\n\n`;
                    result += `✅ Target is reachable. Install tracert/traceroute for full path.\n`;
                    socket.destroy();
                    res.json({ result });
                });
                socket.on('error', () => {
                    result += `Hop ?:  ${ip} — * (unreachable on port 80)\n\n`;
                    result += `⚠️ Target may be blocking connections. Install tracert for full path.\n`;
                    socket.destroy();
                    res.json({ result });
                });
                socket.on('timeout', () => {
                    result += `Hop ?:  ${ip} — * (timed out)\n`;
                    socket.destroy();
                    res.json({ result });
                });
                socket.connect(80, ip);
            });
            return;
        }
        res.json({ result: stdout || stderr });
    });
});

// --- Port Scanner (built-in) ---
app.post('/api/portscan', (req, res) => {
    const { target, startPort, endPort } = req.body;
    if (!target) return res.status(400).json({ error: 'Target is required' });

    const start = parseInt(startPort) || 1;
    const end = Math.min(parseInt(endPort) || 1024, 65535);
    const openPorts = [];
    let scanned = 0;
    const total = end - start + 1;

    for (let port = start; port <= end; port++) {
        const socket = new net.Socket();
        socket.setTimeout(1500);

        socket.on('connect', () => {
            openPorts.push(port);
            socket.destroy();
        });

        socket.on('timeout', () => socket.destroy());
        socket.on('error', () => socket.destroy());
        socket.on('close', () => {
            scanned++;
            if (scanned === total) {
                const result = openPorts.length > 0
                    ? `Open ports on ${target}:\n${openPorts.map(p => `  PORT ${p}/tcp  OPEN`).join('\n')}\n\n${openPorts.length} open port(s) found out of ${total} scanned.`
                    : `No open ports found on ${target} (scanned ${start}-${end})`;
                res.json({ result });
            }
        });

        socket.connect(port, target);
    }
});

// --- HTTP Headers ---
app.post('/api/headers', (req, res) => {
    const { target } = req.body;
    if (!target) return res.status(400).json({ error: 'URL is required' });

    const url = target.startsWith('http') ? target : `https://${target}`;

    const https = url.startsWith('https') ? require('https') : require('http');
    https.get(url, { timeout: 10000 }, (response) => {
        let result = `HTTP/${response.httpVersion} ${response.statusCode} ${response.statusMessage}\n\n`;
        result += '--- Response Headers ---\n';
        for (const [key, value] of Object.entries(response.headers)) {
            result += `${key}: ${value}\n`;
        }

        // Security headers analysis
        result += '\n--- Security Headers Analysis ---\n';
        const secHeaders = {
            'strict-transport-security': 'HSTS',
            'content-security-policy': 'CSP',
            'x-frame-options': 'X-Frame-Options',
            'x-content-type-options': 'X-Content-Type-Options',
            'x-xss-protection': 'X-XSS-Protection',
            'referrer-policy': 'Referrer-Policy',
            'permissions-policy': 'Permissions-Policy'
        };

        for (const [header, name] of Object.entries(secHeaders)) {
            const found = response.headers[header];
            result += found ? `✅ ${name}: ${found}\n` : `❌ ${name}: MISSING\n`;
        }

        res.json({ result });
    }).on('error', (err) => {
        res.json({ result: `Error: ${err.message}`, error: true });
    });
});

// --- Image Forensics (EXIF) ---
app.post('/api/image-forensics', upload.single('image'), (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'No image uploaded' });

    try {
        const ExifParser = require('exif-parser');
        const sharp = require('sharp');
        const buffer = fs.readFileSync(req.file.path);

        let result = `=== IMAGE FORENSICS REPORT ===\n\n`;
        result += `📁 File Information:\n`;
        result += `  Filename: ${req.file.originalname}\n`;
        result += `  Size: ${(req.file.size / 1024).toFixed(2)} KB\n`;
        result += `  MIME Type: ${req.file.mimetype}\n`;
        result += `  Upload Time: ${new Date().toISOString()}\n\n`;

        // EXIF Data
        try {
            const parser = ExifParser.create(buffer);
            const exifData = parser.parse();

            result += `📷 EXIF Metadata:\n`;
            if (exifData.tags) {
                const tags = exifData.tags;
                if (tags.Make) result += `  Camera Make: ${tags.Make}\n`;
                if (tags.Model) result += `  Camera Model: ${tags.Model}\n`;
                if (tags.DateTimeOriginal) result += `  Date Taken: ${new Date(tags.DateTimeOriginal * 1000).toISOString()}\n`;
                if (tags.ExposureTime) result += `  Exposure: ${tags.ExposureTime}s\n`;
                if (tags.FNumber) result += `  F-Number: f/${tags.FNumber}\n`;
                if (tags.ISO || tags.ISOSpeedRatings) result += `  ISO: ${tags.ISO || tags.ISOSpeedRatings}\n`;
                if (tags.FocalLength) result += `  Focal Length: ${tags.FocalLength}mm\n`;
                if (tags.Software) result += `  Software: ${tags.Software}\n`;
                if (tags.GPSLatitude && tags.GPSLongitude) {
                    result += `\n  🌍 GPS Location:\n`;
                    result += `    Latitude: ${tags.GPSLatitude}\n`;
                    result += `    Longitude: ${tags.GPSLongitude}\n`;
                    result += `    Google Maps: https://maps.google.com/?q=${tags.GPSLatitude},${tags.GPSLongitude}\n`;
                }

                if (exifData.imageSize) {
                    result += `\n  📐 Image Dimensions:\n`;
                    result += `    Width: ${exifData.imageSize.width}px\n`;
                    result += `    Height: ${exifData.imageSize.height}px\n`;
                }

                // Dump all tags
                result += `\n  📋 All EXIF Tags:\n`;
                for (const [key, value] of Object.entries(tags)) {
                    result += `    ${key}: ${value}\n`;
                }
            } else {
                result += `  No EXIF data found in this image.\n`;
            }
        } catch (exifErr) {
            result += `  ⚠️ Could not parse EXIF data: ${exifErr.message}\n`;
        }

        // Hash the file
        const md5 = crypto.createHash('md5').update(buffer).digest('hex');
        const sha1 = crypto.createHash('sha1').update(buffer).digest('hex');
        const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');

        result += `\n🔐 File Hashes:\n`;
        result += `  MD5:    ${md5}\n`;
        result += `  SHA-1:  ${sha1}\n`;
        result += `  SHA-256: ${sha256}\n`;

        // Check for embedded files / steganography hints
        result += `\n🔍 Steganography Analysis:\n`;
        const fileStr = buffer.toString('latin1');
        const hasPK = fileStr.includes('PK\x03\x04');
        const hasRar = fileStr.includes('Rar!');
        const has7z = fileStr.includes('7z\xBC\xAF');

        if (hasPK) result += `  ⚠️ ZIP archive signature detected embedded in image!\n`;
        if (hasRar) result += `  ⚠️ RAR archive signature detected embedded in image!\n`;
        if (has7z) result += `  ⚠️ 7z archive signature detected embedded in image!\n`;
        if (!hasPK && !hasRar && !has7z) result += `  ✅ No obvious embedded archives detected.\n`;

        // Cleanup uploaded file
        fs.unlinkSync(req.file.path);

        res.json({ result });
    } catch (err) {
        if (req.file && fs.existsSync(req.file.path)) fs.unlinkSync(req.file.path);
        res.json({ result: `Error analyzing image: ${err.message}`, error: true });
    }
});

// --- File Hash Calculator ---
app.post('/api/hash', upload.single('file'), (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'No file uploaded' });

    try {
        const buffer = fs.readFileSync(req.file.path);

        let result = `=== FILE HASH REPORT ===\n\n`;
        result += `📁 File: ${req.file.originalname}\n`;
        result += `📏 Size: ${(req.file.size / 1024).toFixed(2)} KB\n\n`;
        result += `🔐 Hashes:\n`;
        result += `  MD5:    ${crypto.createHash('md5').update(buffer).digest('hex')}\n`;
        result += `  SHA-1:  ${crypto.createHash('sha1').update(buffer).digest('hex')}\n`;
        result += `  SHA-256: ${crypto.createHash('sha256').update(buffer).digest('hex')}\n`;
        result += `  SHA-512: ${crypto.createHash('sha512').update(buffer).digest('hex')}\n`;

        fs.unlinkSync(req.file.path);
        res.json({ result });
    } catch (err) {
        if (req.file && fs.existsSync(req.file.path)) fs.unlinkSync(req.file.path);
        res.json({ result: `Error: ${err.message}`, error: true });
    }
});

// --- Subnet Calculator ---
app.post('/api/subnet', (req, res) => {
    const { ip, cidr } = req.body;
    if (!ip) return res.status(400).json({ error: 'IP address is required' });

    try {
        const parts = ip.split('.').map(Number);
        const prefix = parseInt(cidr) || 24;

        if (parts.length !== 4 || parts.some(p => p < 0 || p > 255)) {
            return res.json({ result: 'Invalid IP address format', error: true });
        }

        const ipInt = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
        const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
        const network = (ipInt & mask) >>> 0;
        const broadcast = (network | ~mask) >>> 0;
        const firstHost = (network + 1) >>> 0;
        const lastHost = (broadcast - 1) >>> 0;
        const totalHosts = Math.pow(2, 32 - prefix) - 2;

        const intToIp = (n) => `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;

        let result = `=== SUBNET CALCULATOR ===\n\n`;
        result += `Input: ${ip}/${prefix}\n\n`;
        result += `Network:     ${intToIp(network)}/${prefix}\n`;
        result += `Subnet Mask: ${intToIp(mask)}\n`;
        result += `Broadcast:   ${intToIp(broadcast)}\n`;
        result += `First Host:  ${intToIp(firstHost)}\n`;
        result += `Last Host:   ${intToIp(lastHost)}\n`;
        result += `Total Hosts: ${totalHosts > 0 ? totalHosts : 0}\n`;
        result += `Wildcard:    ${intToIp(~mask >>> 0)}\n`;
        result += `IP Class:    ${parts[0] < 128 ? 'A' : parts[0] < 192 ? 'B' : parts[0] < 224 ? 'C' : parts[0] < 240 ? 'D' : 'E'}\n`;
        result += `Private:     ${parts[0] === 10 || (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) || (parts[0] === 192 && parts[1] === 168) ? 'Yes' : 'No'}\n`;

        res.json({ result });
    } catch (err) {
        res.json({ result: `Error: ${err.message}`, error: true });
    }
});

// --- SSL/TLS Certificate Check ---
app.post('/api/ssl', (req, res) => {
    const { target } = req.body;
    if (!target) return res.status(400).json({ error: 'Hostname is required' });

    const hostname = target.replace(/^https?:\/\//, '').split('/')[0];

    const socket = tls.connect(443, hostname, { servername: hostname }, () => {
        const cert = socket.getPeerCertificate();
        let result = `=== SSL/TLS CERTIFICATE ===\n\n`;
        result += `🌐 Host: ${hostname}\n`;
        result += `🔒 Protocol: ${socket.getProtocol()}\n`;
        result += `🔑 Cipher: ${socket.getCipher().name}\n\n`;
        result += `📜 Certificate Details:\n`;
        result += `  Subject: ${cert.subject ? JSON.stringify(cert.subject) : 'N/A'}\n`;
        result += `  Issuer: ${cert.issuer ? JSON.stringify(cert.issuer) : 'N/A'}\n`;
        result += `  Valid From: ${cert.valid_from}\n`;
        result += `  Valid To: ${cert.valid_to}\n`;
        result += `  Serial: ${cert.serialNumber}\n`;
        result += `  Fingerprint: ${cert.fingerprint}\n`;
        result += `  Fingerprint256: ${cert.fingerprint256}\n`;

        // Check expiry
        const expiry = new Date(cert.valid_to);
        const now = new Date();
        const daysLeft = Math.ceil((expiry - now) / (1000 * 60 * 60 * 24));
        result += `\n  ⏰ Days Until Expiry: ${daysLeft}\n`;
        result += daysLeft < 30 ? `  ⚠️ Certificate expires soon!\n` : `  ✅ Certificate is valid.\n`;

        if (cert.subjectaltname) {
            result += `\n  📋 Subject Alt Names:\n`;
            cert.subjectaltname.split(',').forEach(san => {
                result += `    ${san.trim()}\n`;
            });
        }

        socket.end();
        res.json({ result });
    });

    socket.on('error', (err) => {
        res.json({ result: `Error: ${err.message}`, error: true });
    });

    socket.setTimeout(10000, () => {
        socket.destroy();
        res.json({ result: 'Connection timed out', error: true });
    });
});

// Start server
app.listen(PORT, () => {
    console.log(`\n🛡️  CyberSec Dashboard running at http://localhost:${PORT}\n`);
});
