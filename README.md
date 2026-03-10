# AI Cybersecurity Vulnerability Scanner Web App

A full-stack cybersecurity platform for ethical hacking and penetration testing education. Scans websites for vulnerabilities, simulates attacks, analyzes malware indicators, and generates a security risk score dashboard.

---

## Project Structure

```
cyber-ai-scanner/
├── frontend/                 # React + Vite + Tailwind + Chart.js
│   ├── src/
│   │   ├── api/             # API client
│   │   ├── components/      # Reusable UI components
│   │   ├── pages/           # Home, Scanner, Results, Dashboard, Reports
│   │   └── main.jsx, App.jsx, index.css
│   ├── package.json
│   └── vite.config.js
├── backend/                  # Node.js + Express
│   ├── config/              # Database connection
│   ├── models/              # MongoDB ScanReport model
│   ├── routes/              # scanRoutes, reportRoutes
│   ├── utils/               # pythonRunner, riskCalculator
│   ├── server.js
│   └── package.json
├── security-engine/          # Python scanning scripts
│   ├── vulnerability_scanner.py   # SQLi, XSS, headers, dir traversal, weak auth
│   ├── network_scanner.py         # Nmap port/service detection
│   ├── attack_simulator.py        # SQLi, XSS, dir traversal, brute force sim
│   ├── malware_analyzer.py        # Suspicious domains, obfuscation
│   ├── risk_analyzer.py           # Score & recommendations
│   └── requirements.txt
└── README.md
```

---

## Prerequisites

- **Node.js** (v18+)
- **Python 3.8+**
- **MongoDB** (local or MongoDB Atlas)
- **Nmap** (optional, for real network scanning; fallback simulation if not installed)

---

## Setup Instructions

### 1. MongoDB

Start MongoDB locally or use MongoDB Atlas. Default connection: `mongodb://localhost:27017/cyber_scanner`

```bash
# Windows (if MongoDB installed as service)
net start MongoDB

# Or use MongoDB Atlas connection string in .env
```

### 2. Python Environment

```powershell
cd cyber-ai-scanner\security-engine
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 3. Backend

```powershell
cd cyber-ai-scanner\backend
copy .env.example .env
npm install
npm run dev
```

Backend runs on **http://localhost:5000**

### 4. Frontend

```powershell
cd cyber-ai-scanner\frontend
npm install
npm run dev
```

Frontend runs on **http://localhost:3000** (proxies API to backend)

---

## Run Commands

| Command | Location | Description |
|---------|----------|-------------|
| `npm run dev` | backend | Start Express API with auto-reload |
| `npm start` | backend | Start Express API |
| `npm run dev` | frontend | Start Vite dev server |
| `npm run build` | frontend | Production build |
| `npm run preview` | frontend | Preview production build |

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/scan` | Run security scan. Body: `{ "url": "https://example.com" }` |
| GET | `/api/scan/report/:id` | Get scan report by ID |
| GET | `/api/scan/reports` | List all reports |
| GET | `/api/report/:id/pdf` | Download report (HTML, printable as PDF) |
| GET | `/api/health` | Health check |

---

## Features

1. **Vulnerability Scanner** – SQL Injection, XSS, security misconfiguration, missing headers, directory traversal, weak auth
2. **Attack Simulation** – SQLi/XSS/dir traversal payload tests, brute force simulation (form detection only)
3. **Network Scanner** – Nmap-based open ports; simulated if Nmap unavailable
4. **Malware Analyzer** – Suspicious domains, obfuscated scripts, malware keywords
5. **Risk Score** – `100 - (High×20 + Medium×10 + Low×5)`
6. **Dashboard** – Charts, vulnerability distribution, scan history
7. **Reports** – Downloadable HTML report (print to PDF)

---

## Testing URLs

Use localhost for safe testing:

- http://localhost:3000 (frontend itself)
- http://localhost:5000 (backend)
- https://example.com (public test site)

---

## Environment Variables (.env)

```env
PORT=5000
MONGODB_URI=mongodb://localhost:27017/cyber_scanner
PYTHON_PATH=python
SECURITY_ENGINE_PATH=../security-engine
NMAP_PATH=nmap
```

---

## Important

**For educational and ethical hacking use only.** Only scan websites you own or have explicit permission to test.
