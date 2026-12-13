# ReadyRelay AI

ReadyRelay is an AI-assisted community incident reporting and resource coordination app. It helps members submit reports, organize community information, and follow human-reviewed status updates. It is **not** an emergency dispatch service and does not contact responders.

## What is included

### Community member experience
- Responsive dashboard with report, priority, category, and resource summaries.
- Incident submission with AI-assisted category and review-priority suggestions.
- Safe local fallback triage when the selected AI service is unavailable.
- Duplicate-similarity hints, report ownership, and report editing.
- Searchable and filterable community incident list with pagination.
- Personal report view, resource directory, account settings, and password change.
- In-app notifications when a report is submitted or its review status changes.
- Optional password recovery by email.
- Dark/light theme preference and installable PWA shell.

### Administrator experience
- Human-review workflow with Reviewed, Monitoring, Escalated, and Resolved statuses.
- Notifications for newly submitted reports.
- Create, edit, and remove shared directory resources.
- CSV export of incident records.
- Administrator accounts are created separately; public registration cannot grant admin privileges.

### Security and reliability improvements
- CSRF tokens on state-changing forms.
- Password hashing, login/register/report/reset throttling, and session cookie protections.
- Permission checks for reviews and shared resource management.
- Password reset links are signed, expire after 60 minutes, and become invalid after a password change.
- Security response headers, request size limit, and formula-injection protection in CSV exports.
- PostgreSQL URL normalization and connection health checks.
- Additive database initialization for the `updated_at` field on existing SQLite/PostgreSQL installations.
- No automatically seeded public demo administrator or hard-coded demo password. If an existing database still has the original `demo@readyrelay.ai` / `Demo1234!` account, initialization disables that published credential and removes its administrator role.

## Tech stack

- Python 3.11+
- Flask 3.1
- Flask-SQLAlchemy / SQLAlchemy
- SQLite for local development; PostgreSQL recommended for production
- Vanilla HTML, CSS, and JavaScript
- Optional OpenAI Responses API integration
- Gunicorn and Docker support

## Local development

### Windows PowerShell

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
flask --app app init-db
flask --app app create-admin
python app.py
```

### macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
flask --app app init-db
flask --app app create-admin
python app.py
```

Open `http://127.0.0.1:5000`. Create the first administrator with the interactive `create-admin` command. Community members can then create accounts from the sign-up page. There is no shared demo password.

## Optional AI triage

For local Windows use, install Ollama on the same machine as Flask. Run `ollama pull qwen2.5:7b` once, then `py -m flask --app app check-ollama` from the app folder. Set these values in `.env` and restart Flask:

```env
AI_PROVIDER=ollama
OLLAMA_MODEL=qwen2.5:7b
```

This mode uses the local Ollama service on 127.0.0.1:11434. Keep the service running. A slow or unavailable model or invalid reply triggers keyword analysis without calling OpenAI. Docker containers have their own loopback interface. Use `AI_PROVIDER=keywords` to skip model calls. Without an explicit provider, an existing OpenAI key selects OpenAI, otherwise the app tries Ollama.

For optional OpenAI use:

```env
AI_PROVIDER=openai
OPENAI_API_KEY=your_key_here
OPENAI_MODEL=gpt-5-mini
```

The AI suggests a category, review priority, neutral summary, and coordination checklist. Its output is validated before it is saved. If the selected provider fails, ReadyRelay uses the local fallback. Every AI result is presented as unverified and must be reviewed by a person.

## Optional password-reset email

Configure SMTP to enable the Forgot Password flow:

```env
PUBLIC_BASE_URL=https://your-domain.example
SMTP_HOST=smtp.your-provider.example
SMTP_PORT=587
SMTP_USE_SSL=false
SMTP_USER=your-smtp-username
SMTP_PASSWORD=your-smtp-password
MAIL_FROM=ReadyRelay <no-reply@your-domain.example>
```

For implicit TLS on port 465, set `SMTP_USE_SSL=true`. Use a provider-specific app password or mail credential; never commit it to source control. The app responds with a generic confirmation whether or not an account exists. Without SMTP settings, reset emails are not sent and a warning is written to the server log.

## Production deployment

Use a unique secret, HTTPS, and PostgreSQL. Generate the secret with:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Set these in your production environment:

```env
APP_ENV=production
SECRET_KEY=<unique-random-value-at-least-32-characters>
DATABASE_URL=postgresql+psycopg://USER:PASSWORD@HOST:5432/readyrelay
FLASK_DEBUG=0
ALLOW_PUBLIC_REGISTRATION=true
PUBLIC_BASE_URL=https://your-real-domain.example
```

Never use the development secret from `.env.example` in production. `APP_ENV=production` makes the app refuse to start if the secret is missing or too short, enables secure session cookies, and adds HSTS. HSTS should only be enabled when the site is served over HTTPS.

Install and start with Gunicorn:

```bash
pip install -r requirements.txt
gunicorn --workers 2 --threads 4 --timeout 40 --bind 0.0.0.0:5000 app:app
```

The database tables are created automatically on first request when `AUTO_INIT_DB=true` (the local-development default). For production, initialize the database before starting Gunicorn, then set `AUTO_INIT_DB=false` so multiple worker processes do not race to create or migrate tables:

```bash
flask --app app init-db
flask --app app create-admin
```

### Docker Compose (app + PostgreSQL)

1. Copy `.env.example` to `.env`.
2. Set a unique `SECRET_KEY`, a long alphanumeric/hex `POSTGRES_PASSWORD`, `PUBLIC_BASE_URL`, and `APP_ENV=production`. For example, generate the database password with `python -c "import secrets; print(secrets.token_hex(24))"`.
3. Run:

```bash
docker compose up --build -d
docker compose exec web flask --app app create-admin
```

The app is exposed at `http://localhost:5000` by default. Put it behind a TLS-enabled reverse proxy before public launch. The PostgreSQL data volume persists across container rebuilds.

`/healthz` returns a minimal database-backed health result and can be used by deployment health checks.

## PWA behavior

ReadyRelay can be installed from a supported browser. Its service worker caches only the static application shell. It does **not** cache authenticated pages, incident details, account data, or API responses. Submitting reports and changing records still requires an active connection; the offline page explains this instead of pretending changes were saved.

## Important production checklist

Before opening the app to the public:

- Use HTTPS and a unique production `SECRET_KEY`.
- Use managed PostgreSQL and configure automated backups/restore testing.
- Configure SMTP and test password recovery from the deployed domain.
- Set `PUBLIC_BASE_URL` to the real HTTPS origin.
- Review public registration and your community's account onboarding policy.
- Configure server logs, uptime monitoring, and database monitoring.
- Define who is responsible for human review and keep the official emergency contact process visible.
- Add a privacy notice, data-retention policy, and jurisdiction-specific review before storing real incident reports.

This package is a strengthened release candidate, not a certification of operational readiness for emergency response. It has no live dispatch integration, verified location geocoding, evidence upload, SMS gateway, identity verification, multi-organization tenancy, or formal audit/compliance certification.

## Project structure

```text
readyrelay-ai/
├── app.py
├── requirements.txt
├── .env.example
├── Dockerfile
├── docker-compose.yml
├── Procfile
├── templates/
│   ├── base.html
│   ├── login.html
│   ├── register.html
│   ├── forgot_password.html
│   ├── reset_password.html
│   ├── dashboard.html
│   ├── report.html
│   ├── incidents.html
│   ├── incident.html
│   ├── edit_incident.html
│   ├── resources.html
│   ├── edit_resource.html
│   ├── notifications.html
│   ├── settings.html
│   └── error.html
└── static/
    ├── css/style.css
    ├── js/app.js
    ├── img/icon.svg
    ├── manifest.webmanifest
    ├── offline.html
    └── sw.js
```
