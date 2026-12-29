# GEMINI.md — VibeShield AI Workspace Rules

> **Brand:** VibeShield AI — *"Code freely. Deploy securely."*
> **Purpose:** Pre-launch security auditing, ML false-positive triage, secret & slopsquatting detection, and guided AI remediation platform for AI-generated ("vibe-coded") web applications.

---

## 1. Core Agent Operating Rules
1. **Plan First, Execute Phase-by-Phase:** Work strictly one phase at a time (Phases 0 → 8). Do not start Phase `N+1` until Phase `N`'s verification gate passes cleanly.
2. **Verification Gates (Mandatory):** At the end of every phase, execute real automated checks (`docker compose config`, Tailwind build, `pytest`, Django `check`, FastAPI `TestClient`, ML pipeline assertions, or browser smoke checks) and report exact outputs.
3. **Zero Fabrication:** Never hardcode fake scan results, fake ML metrics, fake citations, or placeholder secrets. Every scanner finding, EDA plot, metric in `ml/reports/model_metrics.json`, and RAG citation must originate from real code execution.
4. **Windows 11 / Cross-Platform Safety:**
   - Host environment is Windows with Docker Desktop (`python:3.12-slim` inside containers for consistent ML/AppSec wheels).
   - Run Linux-sensitive datasets and tools (`Samsung/CredData`, Semgrep CE, Gitleaks, Google OSV-Scanner) **strictly inside Linux Docker containers** so NTFS filename restrictions (e.g., `version->1.2.js`) never break execution.
   - Always use UTF-8 encoding (`encoding="utf-8"`) for file I/O in Python and `pathlib.Path` for cross-platform paths.
5. **Security-First Engineering (Non-Negotiable):**
   - **SSRF Protection:** Every outbound HTTP fetch for user-supplied URLs must resolve DNS and block loopback, RFC1918 private networks, link-local (`169.254.169.254`), multicast, reserved, and IPv6 unique-local/loopback ranges. Disable blind cross-host redirects (`follow_redirects=False`).
   - **Strict User Isolation:** Every `Project`, `Scan`, `Finding`, `FindingFeedback`, and `RemediationChat` query for authenticated users must be scoped to `request.user`. Guest scans are strictly scoped to `request.session.session_key`.
   - **Global Secret Redaction:** Pass all snippets, logs, chat context, and stored findings through a centralized secret redactor (`sk_live_****`, JWTs, Bearer tokens, DB URLs, private keys, AWS/GitHub/Supabase/Gemini keys) **before** persistence, LLM calls, or UI rendering.
   - **XSS & Injection Defense:** Use `DOMPurify.sanitize(html, { USE_PROFILES: { html: true } })` for all `marked`-rendered Markdown, CSP nonces on inline scripts/styles, CSRF protection on forms/htmx requests, and prompt-injection delimiters + system guardrails in the Remediation Chatbot.
   - **Zero-Storage Ephemeral Code Scanning:** Clone/extract user repositories into isolated temp directories, mount **read-only** into ephemeral `--network none` Docker containers, never execute untrusted repository code/scripts, enforce size & zip-slip/zip-bomb limits, and delete temp directories & containers in `finally` blocks immediately after parsing results.
   - **No Secrets in VCS:** Never commit `.env`, API keys, OAuth secrets, or unmasked credentials from datasets (`Samsung/CredData`).

---

## 2. Architecture & Directory Layout

```text
vibeshield-ai/
├── GEMINI.md                     # This workspace rules file
├── docker-compose.yml            # db, redis, web, celery_worker, celery_beat, ai_service
├── .env.example                  # All environment variables (zero real secrets)
├── backend/                      # Django + DRF + django-allauth + Celery
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── manage.py
│   ├── config/                   # settings, urls, wsgi, asgi, celery
│   ├── apps/
│   │   ├── accounts/             # Custom user/OAuth tweaks & guest-to-user handoff signal
│   │   ├── projects/             # Project, domain verification, SSRF guard
│   │   ├── scans/                # Scan, Finding, FindingFeedback, RemediationChat, tasks
│   │   └── web/                  # Views, htmx partials, landing, dashboard, workspace, report
│   └── tests/                    # pytest suite (auth, isolation, SSRF, scans, re-verify)
├── ai_service/                   # FastAPI microservice (ML inference, RAG, LiteLLM SSE)
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── app/
│   │   ├── main.py               # Internal API key middleware, lifespan model loading
│   │   ├── routers/              # triage.py, remediate.py, chat.py
│   │   └── services/             # ml_service.py, rag_service.py, llm_gateway.py, redactor.py
│   └── tests/                    # FastAPI TestClient unit tests
├── scanner_sandbox/              # Ephemeral --network none Linux scanner container
│   ├── Dockerfile                # Semgrep CE + Gitleaks + Google OSV-Scanner
│   ├── rules/
│   │   └── vibecode_custom.yaml  # Custom rules: missing auth, IDOR, CORS, leaked env keys
│   └── run_scan.sh               # Read-only mount entrypoint producing JSON reports
├── ml/                           # Reproducible datasets, EDA, cleaning, training, RAG ingest
│   ├── data/
│   │   ├── raw/                  # Downloaded raw datasets (gitignored)
│   │   └── processed/            # Clean, masked datasets (*_processed.csv, creddata_lines.parquet)
│   ├── scripts/
│   │   ├── download_datasets.py  # HF/GitHub downloaders
│   │   ├── extract_creddata.py   # Executed strictly inside Linux Docker container
│   │   ├── eda_and_clean.py      # EDA plots, IQR capping, log1p skewness treatment
│   │   ├── train_models.py       # Feature eng, selection, CV, XGBoost vs baselines
│   │   ├── ingest_owasp_rag.py   # Markdown chunking + MiniLM-L6-v2 + pgvector HNSW
│   │   └── retrain_from_feedback.py
│   ├── artifacts/                # Saved .joblib pipelines (loaded by ai_service)
│   └── reports/                  # eda/<dataset>/*.png + model_metrics.json
├── frontend/                     # Tailwind CSS v4 source + static JS/CSS build
│   ├── package.json              # @tailwindcss/cli v4 + vendored/copied icon & JS libs
│   ├── src/
│   │   ├── input.css             # @theme tokens, animations, print stylesheet
│   │   └── js/                   # app.js, charts.js, chat_stream.js, diff_viewer.js
│   └── static/                   # Compiled CSS & JS mounted into Django STATICFILES_DIRS
└── benchmarks/
    └── vibe_eval_suite/          # 10 paired vulnerable vs. fixed mini apps (Phase 8)
```

---

## 3. Finalized Technical Decisions
- **Runtime (Containers):** `python:3.12-slim` for `web`, `celery_worker`, `celery_beat`, `ai_service`, and `scanner_sandbox`.
- **Database:** `pgvector/pgvector:pg16` (PostgreSQL 16 + `pgvector` HNSW index on `owasp_knowledge_chunks`, 384-dim `all-MiniLM-L6-v2`).
- **Cache & Broker:** `redis:7-alpine` (Celery broker/results + `django-ratelimit` cache for `3 scans/day` per IP guest cap).
- **Auth & Handoff:** `django-allauth` (email/password + GitHub OAuth). Guest scans are keyed by `request.session.session_key` and transferred to `User` on `user_logged_in` / `user_signed_up` signals. Auto-purged after 24 hours by Celery Beat.
- **LLM Gateway (`litellm` Router, automatic `429` failover):**
  1. Primary: `PRIMARY_MODEL` env (default `gemini/gemini-2.5-flash`)
  2. Fast Backup: `groq/llama-3.3-70b-versatile`
  3. Local Offline Fallback: `ollama/qwen2.5-coder:7b` (`http://host.docker.internal:11434`)
- **Service Auth:** `ai_service` requires `X-Internal-Service-Key` matching `INTERNAL_SERVICE_KEY` env var (constant-time `hmac.compare_digest` check).
- **UI Design Tokens (Dark-First DevSecOps SaaS — NO neon Matrix theme):**
  - Canvas `#0B0F19` | Elevated Surface `#111827` | Border `#1F2937`
  - Primary/AI Accent `#6366F1` (hover `#4F46E5`) | Verified/Secure `#10B981`
  - Text Primary `#F8FAFC` | Text Muted `#94A3B8`
  - Severity Pills: Critical `#EF4444`, High `#F97316`, Medium `#EAB308`, Low/Info `#38BDF8`
  - Print (`@media print`): `#FFFFFF` canvas, `#0F172A` text
  - Fonts: `Plus Jakarta Sans`, `Inter`, `JetBrains Mono`
  - Motion: GPU-composited (`transform`, `opacity`) + `@media (prefers-reduced-motion: reduce)`

---

## 4. Coding & Testing Conventions
- **Python:** Type hints on service functions, docstrings on public helpers, `ruff`-friendly formatting, explicit error handling with structured logging (never leak tracebacks to users).
- **Django:** Class-based or clean function views, strict `@login_required` + owner filtering, `django-htmx` partials for incremental updates, CSP middleware generating per-request nonces.
- **Templates/JS:** No inline event handlers with unescaped user data; use Alpine.js + htmx + ES6 modules; sanitize every dynamic HTML chunk from Markdown with `DOMPurify`.
- **Docker:** Non-root users where practical, read-only rootfs/volumes for untrusted code scanning, healthchecks on `db`, `redis`, `ai_service`, and `web`.
- **Git/Hygiene:** Keep `ml/data/raw/`, `.env`, `node_modules/`, `__pycache__/`, and temp scan dirs in `.gitignore`.
