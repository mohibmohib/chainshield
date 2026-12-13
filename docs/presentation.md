---
title: ChainShield — AI-Assisted Smart Contract Security & Audit Verification
---

# Slide 1: Title
## **ChainShield**
### AI-Assisted Smart Contract Security Analysis & Blockchain Audit Verification Platform
- **Project Type:** BS Cyber Security — Web Platform MVP
- **Stack:** Next.js • FastAPI • PostgreSQL / SQLite • Slither • Solidity (Ethereum Sepolia)

---

# Slide 2: Problem Statement
- Smart contracts manage irreversible digital assets and financial logic.
- Common flaws (`tx.origin` auth, reentrancy, unchecked `.call`, `selfdestruct`) lead to high-impact exploits.
- Manual audits are expensive and slow; raw static-analysis output is often hard for developers to interpret.
- **Need:** An accessible, repeatable pre-deployment security workflow with tamper-evident report verification.

---

# Slide 3: Solution Overview — ChainShield
1. **Upload:** Authenticated developers upload `.sol` contracts (validated & SHA-256 hashed).
2. **Analyze:** Isolated static analysis via **Slither** and **Custom Rules**.
3. **Score:** Deduplicated, transparent **`0–100` Risk Score (`v1`)**.
4. **Explain:** **Advisory AI** translates findings into impact, remediation, and test steps.
5. **Verify:** **PDF Reports** hashed with SHA-256 and registered on **Ethereum Sepolia** (`AuditRegistry.sol`).

---

# Slide 4: System Architecture
```
[Next.js Web UI] ──(HTTPS + JWT)──> [FastAPI Backend (/api/v1)]
                                        │
        ┌───────────────────────────────┼───────────────────────────────┐
        ▼                               ▼                               ▼
[Analysis Sandbox]              [AI Provider Adapter]           [Sepolia AuditRegistry]
 Slither + Custom Rules          Prompt-Injection Guard          SHA-256 Report Proof
        │                               │                               │
        └───────────────────────────────┴───────────────────────────────┘
                                        ▼
                        [PostgreSQL / SQLite + Private Storage]
```
- **Strict Trust Boundaries:** Browser never holds AI keys or Sepolia issuer private keys; uploaded Solidity is never executed on the host.

---

# Slide 5: Security & Isolation Controls
- **Authentication:** Argon2id password hashing, 15-min JWT access tokens, rotated & revocable refresh tokens with reuse detection.
- **Authorization:** Role-Based Access Control (`developer`, `admin`) + strict per-resource ownership checks + audit logging (`audit_logs`).
- **Upload Hardening:** `.sol` extension check, 512 KB cap, UTF-8 & null-byte validation, UUID-based private storage paths.
- **Sandbox Execution:** `shell=False` subprocess arrays, isolated temp directories, stripped secrets, strict per-tool timeouts.

---

# Slide 6: Vulnerability Detection & Risk Scoring
- **Slither:** AST/SlithIR static analysis via `solc 0.8.24` (`--json -`).
- **Custom Rules (`CS-001`–`CS-005`):** `tx.origin`, `selfdestruct`, `.call`/`.delegatecall`, `block.timestamp`, floating pragma.
- **Deduplication & `v1` Scoring:**
  - Overlapping findings at `(category, file, line)` are counted **once** (max severity kept).
  - Weights: Critical `25`, High `15`, Medium `7`, Low `2`, Informational `0` (capped at `100`).

---

# Slide 7: AI-Assisted Explanations (Advisory Only)
- **Role:** Explains *existing* scanner findings—never replaces deterministic analyzers or alters severity.
- **Prompt-Injection Defense:** Source snippets (`<= 1500` chars) wrapped in `<untrusted_code>` delimiters with explicit ignore-instructions rules.
- **Strict Output Schema:** Pydantic-validated JSON (`explanation`, `potential_impact`, `preconditions`, `suggested_remediation`, `illustrative_fix`, `validation_steps`, `limitations`).
- **Graceful Failure:** AI outages return HTTP `503` without affecting completed scan results.

---

# Slide 8: On-Chain Audit Verification (`AuditRegistry.sol`)
- **Contract:** Solidity `^0.8.24` using OpenZeppelin `AccessControl` (`DEFAULT_ADMIN_ROLE`, `ISSUER_ROLE`).
- **Functions:**
  - `registerAudit(auditId, reportHash, sourceHash)`
  - `verifyAudit(auditId, suppliedReportHash)`
  - `getAudit(auditId)`
  - `revokeAudit(auditId)` (preserves historical record)
- **Client-Side Privacy:** Public `/verify` page computes the PDF's SHA-256 hash **inside the user's browser** via Web Crypto API.

---

# Slide 9: Verification & Evaluation Results
- **Backend Automated Suite (`pytest`):** **21 / 21 tests passed** (Auth, RBAC, Upload Security, Slither/Custom Analysis, Risk/AI Safety, PDF/Blockchain, E2E).
- **Smart Contract (`npx hardhat test`):** **4 / 4 tests passed** (Roles, Zero/Duplicate rejections, Verification, Revocation).
- **Frontend (`tsc` & `next build`):** Type-safe production build across **10 App Router routes**.
- **Educational Corpus (5 Contracts):** Precision `1.00`, Recall `1.00` (baseline regression check; not claimed as production certification).

---

# Slide 10: Limitations & Future Enhancements
- **Current MVP Scope:** Single/flattened `.sol` files, Ethereum Sepolia testnet, `mock` / `openai` AI adapters.
- **Future Enhancements:**
  - Multi-file GitHub/PR integration & CI/CD security gates.
  - Additional fuzzing/symbolic analyzers in Linux container workers.
  - Mainnet deployment & multi-chain audit registries.
- **Live Demo:** `http://localhost:3000` • API Docs: `http://localhost:8000/docs`
