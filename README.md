# 🛡️ CyberSec Dashboard

A live, web-based cybersecurity toolkit that runs **11 security tools** directly from your browser. Built with Node.js and Express — no external tool installations required.

![Version](https://img.shields.io/badge/version-1.0.0-brightgreen)
![Node](https://img.shields.io/badge/node-%3E%3D14.0.0-blue)
![License](https://img.shields.io/badge/license-MIT-yellow)

---

## 🚀 Quick Start

```bash
# 1. Clone the repository
git clone <your-repo-url>
cd Websecurity-up

# 2. Install dependencies
npm install

# 3. Start the server
npm start

# 4. Open in browser
# Navigate to http://localhost:3000
```

---

## 🧰 Tools Included

### 🔍 Reconnaissance

| Tool | Description | External Dependency |
|------|-------------|---------------------|
| **Nmap Scanner** | Network discovery & port scanning with 6 scan modes (Quick, Intense, Ping, All Ports, OS Detection, Vulnerability) | Optional — built-in fallback included |
| **WHOIS Lookup** | Domain registration info, expiry dates, registrar details, nameservers | ❌ None (uses `whois-json`) |
| **DNS Lookup** | Query DNS records — A, AAAA, MX, NS, TXT, CNAME, SOA, ANY + reverse DNS | ❌ None (uses Node.js `dns` module) |
| **HTTP Headers** | Analyze response headers & audit 7 security headers (HSTS, CSP, X-Frame-Options, etc.) | ❌ None |

### 🌐 Network

| Tool | Description | External Dependency |
|------|-------------|---------------------|
| **Ping** | ICMP connectivity test with configurable count | Optional — TCP fallback included |
| **Traceroute** | Trace network path to a target host | Optional — connectivity fallback included |
| **Port Scanner** | TCP port scanner with custom port ranges (1–65535) | ❌ None (pure Node.js) |
| **Subnet Calculator** | Calculate network/broadcast/host range from IP + CIDR | ❌ None (pure math) |
| **SSL/TLS Checker** | Inspect SSL certificates, cipher suites, expiry, SANs | ❌ None (uses Node.js `tls` module) |

### 🔬 Forensics

| Tool | Description | External Dependency |
|------|-------------|---------------------|
| **Image Forensics** | Extract EXIF metadata, GPS coordinates, camera info, detect embedded archives (steganography) | ❌ None (uses `exif-parser`) |
| **File Hash** | Calculate MD5, SHA-1, SHA-256, SHA-512 hashes for any uploaded file | ❌ None (uses Node.js `crypto`) |

---

## 📂 Project Structure

```
Websecurity-up/
├── server.js            # Express backend — all API routes & tool logic
├── package.json         # Dependencies & scripts
├── public/
│   ├── index.html       # Dashboard UI — sidebar, tool panels, terminal output
│   ├── style.css        # Cyberpunk-themed styling with animations
│   └── app.js           # Frontend JS — tool functions, API calls, drag & drop
├── uploads/             # Temporary storage for uploaded files (auto-cleaned)
└── README.md
```

---

## 🔌 API Endpoints

All tools are exposed as REST API endpoints:

| Method | Endpoint | Body Parameters |
|--------|----------|-----------------|
| `POST` | `/api/nmap` | `target`, `scanType` (quick/intense/ping/ports/os/vuln) |
| `POST` | `/api/whois` | `target` |
| `POST` | `/api/dns` | `target`, `recordType` (A/AAAA/MX/NS/TXT/CNAME/SOA/ANY) |
| `POST` | `/api/headers` | `target` (URL) |
| `POST` | `/api/ping` | `target`, `count` |
| `POST` | `/api/traceroute` | `target` |
| `POST` | `/api/portscan` | `target`, `startPort`, `endPort` |
| `POST` | `/api/subnet` | `ip`, `cidr` |
| `POST` | `/api/ssl` | `target` (hostname) |
| `POST` | `/api/image-forensics` | `image` (multipart file upload) |
| `POST` | `/api/hash` | `file` (multipart file upload) |

---

## 🖥️ Optional System Tools

The dashboard works **100% out of the box** with built-in Node.js implementations. However, installing these system tools unlocks enhanced capabilities:

| Tool | What It Adds | Install Link |
|------|-------------|--------------|
| **Nmap** | Advanced scan modes, OS fingerprinting, vulnerability scripts | [nmap.org/download](https://nmap.org/download.html) |

> 💡 If a system tool isn't installed, the dashboard automatically falls back to its built-in Node.js alternative.

---

## 🎨 Features

- **🌑 Cyberpunk Dark UI** — Animated grid background, scanline effect, neon green accents
- **📱 Responsive** — Collapsible sidebar for mobile/tablet use
- **⌨️ Keyboard Shortcuts** — Press `Enter` in any input field to run the tool
- **📋 Output Management** — Copy, clear, or download terminal output as `.txt`
- **🖱️ Drag & Drop** — Drag files directly into the upload zones for forensics/hash tools
- **⏱️ Live Clock** — Real-time clock in the top bar
- **🔒 Input Sanitization** — All user inputs are sanitized to prevent command injection

---

## 🛠️ Tech Stack

| Layer | Technology |
|-------|-----------|
| **Backend** | Node.js, Express.js |
| **Frontend** | Vanilla HTML/CSS/JS |
| **Fonts** | JetBrains Mono, Inter (Google Fonts) |
| **Icons** | Font Awesome 6 |
| **File Uploads** | Multer (50MB max) |
| **WHOIS** | whois-json |
| **Image Analysis** | exif-parser, sharp |

---

## ⚠️ Disclaimer

This toolkit is intended for **educational purposes** and **authorized security testing only**. Always obtain proper authorization before scanning networks or systems you do not own. Unauthorized scanning may violate laws and regulations.

---

## 📄 License

MIT License — free to use, modify, and distribute.
