# SecureCodeAI — Phase 1 prototype

Privacy-aware hybrid framework for software vulnerability detection, secure-code recommendation and automated fix verification.
Final-year project, Kuppam Engineering College.

**Team:** Gourinandhana A M · K Deepika · Sreehari Bijukumar · C Akshay Sai · Uday Kiran

## What Phase 1 does

1. **Intake** — paste a snippet, upload files or a ZIP, or give a public GitHub URL (downloaded and read, never cloned or run).
2. **Privacy gateway** — files are classified, secrets are detected and replaced with line-preserving `[REDACTED_*]` tokens. If sensitive files are found the user chooses: exclude, redact, or cancel.
3. **Detection** — Python AST taint analysis, Java/JavaScript pattern rules, optional Semgrep, and optional AI review, correlated into one finding list with CWE, OWASP Top 10:2025 and provisional CERT-In section mappings.
4. **Explanation and chat** — deterministic What/Why/Where/Risk/Fix text, optionally enriched by an AI provider; a scoped security assistant.
5. **Fix** — template or AI patches shown as a diff. Nothing changes until the user approves. A backup is kept, the file is re-scanned, and the result is PASS / FAIL / REGRESSION / REVIEW_REQUIRED. Fixes can be reverted.
6. **Reports** — versioned Markdown reports.

Covered vulnerability classes: SQL injection, XSS, command injection, path traversal, hardcoded secrets, weak cryptography, insecure deserialization, SSRF.

## Run it

### Docker (Windows with Docker Desktop / WSL2)

```bash
cp backend/.env.example backend/.env      # optional; then set the admin values below
export ADMIN_EMAIL=you@example.com ADMIN_PASSWORD='choose-a-long-password'
docker compose up --build
```

Open http://localhost:3000. API docs: http://localhost:8000/docs.

### Without Docker

```bash
# backend
cd backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
python -m scripts.seed_demo                              # optional demo user
uvicorn app.main:app --reload --port 8000

# frontend (second terminal)
cd frontend
npm install
npm run dev                                              # http://localhost:5173, proxies /api to :8000
```

Try it with `samples/demo_project` (zip the folder and upload it): expect 21 findings and 4 redacted secrets. `samples/safe_examples` should produce none.

### AI providers

Configured in `backend/.env`, tried in order (`AI_PROVIDER_ORDER`):

- **Ollama** (local, private): install Ollama and `ollama pull qwen2.5-coder:1.5b`.
- **Groq** (cloud, free tier): set `GROQ_API_KEY`. Used only when the admin allows cloud AI **and** the scan opts in.
- **Rule-based fallback**: always available, clearly labelled as not an LLM.

### Tests

```bash
cd backend && pytest          # 352 tests
cd frontend && npm run build
```

## Layout

```
backend/app/   core/ models/ schemas/ routers/ services/{ingestion,detection,ai,remediation,verification,reporting} utils/
backend/tests/ ingestion/ detection/ ai/ remediation/ core/
frontend/src/  assets/ components/ pages/ context/ hooks/ services/ styles/ utils/
samples/       demo_project/ safe_examples/
```

## Privacy and safety rules (enforced in code and tests)

- Raw secrets never reach an AI provider, the database, logs, reports or diffs. One outbound guard (`sanitize_outbound`) sits in the AI orchestrator.
- Uploaded or repository code is never executed.
- Code is never changed without explicit approval; every patch is backed up, re-verified and revertible.
- Users can only see their own scans (other users' resources return 404; admins see aggregate counts only).
- Severity comes from fixed rules; an AI-suggested severity is stored separately.

## Honest limitations

- A PASS means "the available engines found nothing", not "the code is secure".
- Python gets real taint analysis; Java and JavaScript use pattern rules and delimiter-balance syntax checks.
- Ollama and Groq code paths are tested against mocked HTTP only, not live services. Semgrep is optional and was not exercised here.
- CERT-In mappings are provisional and section-level only.
- The report viewer shows plain Markdown text.
- Rate limiting is in-memory (single process).

## Phase 2 ideas

Deeper Java/JS parsing, more vulnerability classes, a benchmark against public datasets for the paper, richer report rendering/PDF, persistent rate limiting and background workers, and live evaluation of the LLM providers.
