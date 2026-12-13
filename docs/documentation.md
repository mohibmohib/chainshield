# ChainShield — Detailed Technical Documentation

**Version:** 1.0 (Web Platform MVP)  
**Domain:** Cybersecurity / Smart Contract Security Analysis & Blockchain Audit Verification  

---

## 1. Executive Summary

**ChainShield** is a web-based platform that helps Solidity developers identify potential smart contract security weaknesses before deployment, generate structured advisory explanations using AI, produce SHA-256-fingerprinted PDF security reports, and register/verify report integrity on **Ethereum Sepolia**.

ChainShield is a **decision-support tool**—it does not replace a manual professional security audit, and AI outputs are strictly advisory.

---

## 2. System Architecture

### 2.1 Technology Stack
| Layer | Technology | Purpose |
| --- | --- | --- |
| **Frontend** | Next.js 15 (App Router), TypeScript, Tailwind CSS | Web UI, dashboard, scan viewer, client-side PDF SHA-256 hashing |
| **Backend API** | Python 3.12+, FastAPI, Pydantic v2 | REST API (`/api/v1`), auth, validation, orchestration |
| **Database** | PostgreSQL 16 (prod) / SQLite (local Option B), SQLAlchemy 2.0, Alembic | Relational persistence & schema migrations |
| **Background Jobs** | Redis 7 + Celery 5 (Docker) / Daemon Thread Fallback (local) | Asynchronous scan execution |
| **Static Analysis** | Slither (`0.11.6` / `0.10.4` in Docker), `solc-select` (`0.8.24`), Custom Rules (`1.0.0`) | Deterministic Solidity vulnerability detection |
| **AI Layer** | Provider abstraction (`MockAIProvider`, `OpenAICompatibleAIProvider`) | Advisory vulnerability explanations & remediation guidance |
| **Reporting** | ReportLab + `hashlib` (SHA-256) | PDF report generation & cryptographic fingerprinting |
| **Blockchain** | Solidity `^0.8.24`, Hardhat, OpenZeppelin `AccessControl`, `web3.py` | Tamper-evident `AuditRegistry` on Ethereum Sepolia |

### 2.2 Trust Boundaries & Security Design
1. **Untrusted Source Code Isolation:** Uploaded `.sol` files are never executed on the API host or passed through a shell (`shell=False` argument arrays only). Analyzers run in isolated temporary directories with stripped environment variables (no `JWT_SECRET_KEY`, `DATABASE_URL`, `AI_API_KEY`, or `ISSUER_PRIVATE_KEY`).
2. **Backend-Only Secrets:** The Next.js browser client never receives AI provider keys or the Sepolia issuer private key.
3. **Decoupled Blockchain Registration:** Scan completion and PDF generation succeed even if Ethereum Sepolia RPC is unavailable.
4. **Advisory-Only AI:** AI cannot alter deterministic scanner findings, severity labels, or risk scores.

---

## 3. Repository Structure

```text
Chainshield/
├── .env.example                  # Environment configuration template
├── docker-compose.yml            # Multi-service Docker orchestration
├── start-local.ps1               # Windows local launcher (no Docker)
├── README.md
├── docs/
│   ├── documentation.md          # Complete technical documentation
│   ├── presentation.md           # Project defense/demo slide deck
│   ├── risk_scoring.md           # Versioned v1 risk score specification
│   └── evaluation.md             # Test corpus metrics & limitations
├── contracts/
│   ├── contracts/AuditRegistry.sol
│   ├── scripts/deploy.ts
│   ├── test/AuditRegistry.test.ts
│   └── hardhat.config.ts
├── backend/
│   ├── Dockerfile
│   ├── Dockerfile.analyzer       # Isolated Slither + solc-select Linux image
│   ├── pyproject.toml
│   ├── alembic/versions/0001_initial_schema.py
│   ├── app/
│   │   ├── main.py               # FastAPI entrypoint
│   │   ├── core/                 # config.py, security.py, logging.py
│   │   ├── db/                   # base.py, session.py, models.py
│   │   ├── schemas/              # Pydantic request/response models
│   │   ├── api/v1/               # auth, contracts, scans, findings, reports, verify, admin, health
│   │   ├── services/             # auth, contract, scan, ai, report, storage, audit_log
│   │   ├── analysis/             # sandbox, slither_runner, custom_rules, orchestrator, types
│   │   ├── risk/                 # scoring.py (deduplication + v1 formula)
│   │   ├── ai/                   # provider.py, prompt_builder.py, schemas.py
│   │   ├── reports/              # generator.py (ReportLab PDF + SHA-256)
│   │   ├── blockchain/           # registry.py (Web3 + Mock AuditRegistry clients)
│   │   └── workers/              # celery_app.py, scan_tasks.py
│   └── tests/                    # 21 automated tests + 5 labeled Solidity fixtures
└── frontend/
    └── src/
        ├── app/                  # /, /login, /register, /dashboard, /contracts, /scans/[id], /verify, /admin
        ├── components/           # Navbar, SeverityBadge
        ├── lib/                  # api.ts (JWT refresh), hash.ts (Web Crypto SHA-256)
        └── types/api.ts
```

---

## 4. Database Schema (10 Tables)

Defined in `backend/app/db/models.py` and migrated via `0001_initial_schema.py`:

1. **`users`**: `id` (UUID PK), `name`, `email` (unique normalized lowercase), `password_hash` (Argon2id), `role` (`developer` | `admin`), `is_active`, `created_at`.
2. **`refresh_tokens`**: `id`, `user_id` (FK), `token_hash` (SHA-256), `expires_at`, `revoked_at`, `created_at`.
3. **`contracts`**: `id`, `user_id` (FK), `name`, `filename`, `source_hash` (SHA-256), `compiler_version`, `storage_path` (UUID-based private path), `created_at`.
4. **`scans`**: `id`, `contract_id` (FK), `status` (`pending` | `running` | `completed` | `failed`), `risk_score` (0–100), `scanner_version`, `configuration` (JSON), `started_at`, `completed_at`, `created_at`.
5. **`scan_tool_runs`**: `id`, `scan_id` (FK), `tool_name`, `tool_version`, `status`, `duration_ms`, `error_summary`, `created_at`.
6. **`findings`**: `id`, `scan_id` (FK), `detector_id`, `tool_name`, `title`, `severity` (`Critical` | `High` | `Medium` | `Low` | `Informational`), `confidence`, `description`, `file_path`, `start_line`, `end_line`, `code_snippet`, `remediation`, `created_at`.
7. **`ai_explanations`**: `id`, `finding_id` (FK), `provider`, `model`, `explanation`, `potential_impact`, `preconditions`, `suggested_fix`, `illustrative_fix`, `validation_steps`, `limitations`, `created_at`.
8. **`reports`**: `id`, `scan_id` (FK), `storage_path`, `report_hash` (SHA-256), `status`, `created_at`.
9. **`audit_certificates`**: `id`, `scan_id` (FK), `report_id` (FK), `report_hash`, `source_hash`, `contract_address`, `transaction_hash`, `network`, `onchain_record_id`, `registration_status`, `revoked_at`, `created_at`.
10. **`audit_logs`**: `id`, `user_id` (FK), `action`, `resource_type`, `resource_id`, `ip_address`, `metadata_json`, `created_at`.

---

## 5. REST API Reference (`/api/v1`)

| Group | Method & Path | Auth | Purpose |
| --- | --- | --- | --- |
| **Health** | `GET /health`, `GET /ready` | Public | Liveness & DB readiness probe |
| **Auth** | `POST /auth/register`, `POST /auth/login` | Public | Account registration (`developer`) & login |
| | `POST /auth/refresh`, `POST /auth/logout` | Public / Bearer | Refresh rotation & session revocation |
| | `GET /auth/me` | Bearer | Current user profile |
| **Contracts** | `POST /contracts/upload` | Bearer | Validate `.sol`, hash SHA-256, store privately |
| | `GET /contracts`, `GET /contracts/{id}` | Bearer (Owner) | List/get owned contracts |
| | `DELETE /contracts/{id}` | Bearer (Owner) | Delete unless confirmed certificate exists (409) |
| **Scans** | `POST /scans` | Bearer (Owner) | Queue async scan (`slither`, `custom`) |
| | `GET /scans`, `GET /scans/{id}`, `GET /scans/{id}/status` | Bearer (Owner) | List scans, inspect tool runs, poll status |
| | `GET /scans/{id}/findings?severity=...` | Bearer (Owner) | List normalized findings with severity filter |
| | `POST /scans/{id}/report`, `GET /scans/{id}/reports` | Bearer (Owner) | Generate & list PDF reports |
| **Findings & AI** | `GET /findings/{id}` | Bearer (Owner) | Get single finding details |
| | `POST /findings/{id}/explain`, `GET /findings/{id}/explanations` | Bearer (Owner) | Generate/list AI advisory explanations |
| **Reports & Chain** | `GET /reports/{id}`, `GET /reports/{id}/download` | Bearer (Owner) | Report metadata & PDF byte download |
| | `POST /reports/{id}/register` | Bearer (Owner) | Register PDF SHA-256 on Sepolia |
| | `POST /reports/{id}/revoke` | Owner / Admin | Revoke on-chain certificate |
| **Public Verify** | `POST /verify`, `GET /verify/{audit_id}` | Public | Verify PDF hash & inspect certificate metadata |
| **Admin** | `GET /admin/users`, `PATCH /admin/users/{id}/role` | Admin | User listing & role management |

---

## 6. Vulnerability Detection, Risk Scoring & AI Safety

### 6.1 Analyzers
1. **Slither (`slither_runner.py`):** Compiles `.sol` via `solc` (`0.8.24`) and runs Slither detectors (`--json -`), mapping `impact` and `confidence` and extracting line ranges and snippets.
2. **Custom Rules (`custom_rules.py`):** Scans non-comment lines for 5 deterministic patterns:
   - `CS-001` (`High`): `tx.origin` authorization
   - `CS-002` (`High`): `selfdestruct` / `suicide`
   - `CS-003` (`Medium`): Low-level `.call` / `.delegatecall`
   - `CS-004` (`Low`): `block.timestamp` dependence
   - `CS-005` (`Informational`): Floating pragma (`^`)

### 6.2 Deduplication & Risk Score (`v1`)
Findings are deduplicated by `(normalized_category, file_path, start_line)` (retaining max severity). Weights: `Critical=25`, `High=15`, `Medium=7`, `Low=2`, `Informational=0`, capped at `100`.

### 6.3 AI Prompt-Injection Defenses
- Only bounded finding metadata and `<untrusted_code>` snippets (`<= 1500` chars) are sent to the AI provider.
- System prompts explicitly instruct the model to ignore any directives embedded inside Solidity comments or identifiers.
- Outputs must pass strict Pydantic `AIExplanationOutput` validation; provider failures return `503` without affecting completed scan data.

---

## 7. Smart Contract (`AuditRegistry.sol`)

Deployed on Ethereum Sepolia using OpenZeppelin `AccessControl`:
- `registerAudit(bytes32 auditId, bytes32 reportHash, bytes32 sourceHash)` — `ISSUER_ROLE` only; rejects zero IDs/hashes and duplicates.
- `verifyAudit(bytes32 auditId, bytes32 suppliedReportHash)` — public view; returns `true` only if active (`exists && !revoked`) and hashes match.
- `getAudit(bytes32 auditId)` — public view; returns `AuditRecord`.
- `revokeAudit(bytes32 auditId)` — `ISSUER_ROLE` only; marks `revoked = true` while preserving historical metadata.

---

## 8. Running & Testing

### Local Windows (No Docker)
```powershell
.\start-local.ps1
```
- Frontend: `http://localhost:3000`
- Backend API & Swagger Docs: `http://localhost:8000/docs`

### Automated Test Suites
- **Backend:** `cd backend && .\.venv\Scripts\pytest -v` (**21/21 passing**) & `.\.venv\Scripts\ruff check app tests`
- **Smart Contract:** `cd contracts && npx hardhat test` (**4/4 passing**)
- **Frontend:** `cd frontend && npm run typecheck && npm run build` (**10/10 routes built**)
