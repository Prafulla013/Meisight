# Meisight

Meisight is a tool for checking suspicious URLs and reviewing basic website security settings. It looks for signs commonly associated with scam links, malicious downloads, and poorly configured websites.

The project runs locally and doesn't require API keys, a database, or paid services.

## Requirements

- Python 3.11 or newer
- Node.js 20.9 or newer

## Getting Started

### 1. Start the Backend

**macOS / Linux**

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

**Windows (PowerShell)**

```powershell
cd backend
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Once the server is running, check:

http://localhost:8000/api/health

### 2. Start the Frontend

Open another terminal:

```bash
cd frontend
npm install
npm run dev
```

Open http://localhost:3000 in your browser.

Use `localhost` rather than `127.0.0.1` for the frontend. The backend CORS settings currently allow `http://localhost:3000`.

**Production build**

```bash
npm run build
npm start
```

By default, the frontend connects to `http://localhost:8000`. You can change this using the `NEXT_PUBLIC_API_URL` environment variable before building or starting the frontend.

## Running Tests

From the backend directory:

```bash
pip install -r requirements-dev.txt
pytest
```

## API Endpoints

### `GET /api/health`

Checks whether the backend is running.

Example response:

```json
{"status": "ok"}
```

### `POST /api/audit`

Accepts a URL and returns an audit report.

Request body (`application/json`):

```json
{
  "url": "https://www.python.org",
  "allow_local": false
}
```

**Response status codes**

| Status | Description |
| --- | --- |
| 200 | Audit report returned. If the website is unreachable, address checks are still included, but no hardening grade is provided. |
| 403 | The target resolves to a non-public address. |
| 415 | Request body is not JSON. |
| 422 | Request validation failed. |

## How Scoring Works

Meisight uses two separate scores to evaluate a website.

**Scam Risk Score**

This score combines findings from address checks, downloads, page content, SSL certificates, and domain age. Each finding has a weight, and the total is capped at 100.

If the final domain appears on the official domain list, the score is reduced by half.

| Score | Risk level |
| --- | --- |
| Below 30 | Low Risk |
| 30–59 | Medium Risk |
| 60–100 | High Risk |

**App Hardening Score**

This score starts at 100 and decreases based on detected security configuration issues. Cookie-related penalties are capped at 15 points.

| Score | Grade |
| --- | --- |
| 90–100 | A |
| 80–89 | B |
| 65–79 | C |
| 50–64 | D |
| Below 50 | F |

## Reports and Block List

- **HTML Reports:** Download an audit report as a standalone HTML file. It includes charts, findings, and suggested prevention steps. You can also save it as a PDF using your browser's print option (`Ctrl + P`).
- **Markdown and JSON Reports:** The same results can also be downloaded as a Markdown file or a JSON file.
- **Protection Panel:** Medium and High Risk results include block rules, recovery instructions, and links for reporting suspicious websites.
- **History:** Previous audit results are stored in memory and are cleared when the page is reloaded. Downloaded reports stay on your computer.
- **Block List:** Add websites to a local block list and export the entries as uBlock Origin filters. The list is also cleared on reload, so export it first. Meisight generates the filters, but actual blocking is handled by uBlock Origin or by commands you copy and apply yourself.

## Security Considerations

A few measures are in place to reduce the risks involved in checking external websites:

- Redirects are checked at every step. Connections are pinned to the IP address that was checked to help prevent DNS rebinding.
- Cloud metadata addresses remain blocked, even when local targets are allowed.
- Only HTML content is inspected, with a maximum response size of 1.5 MB. Other response bodies are not downloaded, and page scripts are never executed.
- SSL certificate problems are included in the audit results rather than preventing the entire inspection. No website credentials or cookies are sent.
- When a certificate fails verification, it is temporarily written to a file so Python's standard library can read its details. The temporary file is deleted immediately afterward.
- Cookie values are never stored, and passwords included in URLs are masked.
- The API does not have authentication, so it should remain bound to `127.0.0.1` rather than being exposed publicly.

## Known Limitations

- The results are based on detection rules and heuristics. A Low Risk result does not guarantee that a website is safe, and legitimate websites may sometimes be flagged.
- Websites that load most of their content through JavaScript may not provide enough information for the static HTML checks.
- DNS and RDAP lookups use public servers. If those services are slow or restrict requests, the corresponding checks are marked unavailable and the audit continues.
- The official domain list is limited. You can add additional domains in `backend/app/rules.py`.
- The frontend security policy allows inline scripts because Next.js uses them for hydration without a per-request nonce.
