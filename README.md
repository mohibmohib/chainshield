# ChainShield

AI-Assisted Smart Contract Security Analysis and Blockchain Audit Verification Platform (Web MVP).

## Architecture Overview

- **Frontend (`frontend/`):** Next.js (App Router), TypeScript, Tailwind CSS
- **Backend (`backend/`):** Python 3.12+, FastAPI, PostgreSQL 16, Redis, Celery
- **Analysis:** Isolated Slither and custom Solidity rules
- **AI Layer:** Provider-abstracted advisory explanations with strict schema validation (Phase 5)
- **Blockchain (`contracts/`):** Solidity `AuditRegistry` on Ethereum Sepolia Testnet (Phase 6)

## Local Development

1. Copy `.env.example` to `.env` and set local secrets.
2. Start services with Docker Compose:
   ```bash
   docker compose up --build
   ```
3. Verify health:
   - Backend health: `http://localhost:8000/health`
   - Frontend: `http://localhost:3000`
