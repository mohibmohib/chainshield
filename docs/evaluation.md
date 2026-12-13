# ChainShield Evaluation & Limitations Report

## 1. Test Corpus Composition
The MVP evaluation suite (`backend/tests/fixtures/`) consists of **5 labeled educational Solidity contracts**:
- **4 Vulnerable Fixtures:**
  - `tx_origin.sol` (Expected: `CS-001` — authorization via `tx.origin`)
  - `selfdestruct.sol` (Expected: `CS-002` — deprecated `selfdestruct` usage)
  - `low_level_call.sol` (Expected: `CS-003` — low-level `.call` usage)
  - `timestamp_dep.sol` (Expected: `CS-004` — `block.timestamp` dependence)
- **1 Safe Baseline Fixture:**
  - `safe_vault.sol` (Expected: no findings)

## 2. Analyzer Versions & Environment
- **Custom Static Rules:** `1.0.0` (executed in `tests/test_corpus_eval.py`)
- **Slither:** Pinned in `backend/Dockerfile.analyzer` (`slither-analyzer==0.10.4`, `solc==0.8.24`); JSON parsing, timeout handling, and missing-binary isolation verified in `tests/test_analysis.py`.
- **AI Provider:** `MockAIProvider` (`chainshield-advisory-mock-v1`) for deterministic local evaluation; `OpenAICompatibleAIProvider` adapter available for live keys.
- **Blockchain:** Hardhat local EVM (`AuditRegistry.sol`, Solidity `0.8.24`) + `MockAuditRegistryClient` in backend tests; Sepolia deployment script in `contracts/scripts/deploy.ts`.

## 3. Observed Metrics (Educational Corpus)
| Metric | Value |
| --- | --- |
| True Positives (TP) | 4 |
| False Positives (FP) | 0 |
| False Negatives (FN) | 0 |
| Precision | 1.00 |
| Recall | 1.00 |

## 4. Limitations
- **Small Classroom Corpus:** This 5-contract dataset validates baseline detector wiring and regression safety; it is **not** proof of production-grade vulnerability detection performance.
- **Single-File Scope:** The MVP targets single/flattened `.sol` files. Multi-file projects with external imports require flattening or pre-bundled dependencies inside `Dockerfile.analyzer`.
- **Advisory AI & Testnet Proof:** AI explanations are strictly advisory and do not confirm exploitability. Sepolia `AuditRegistry` registration proves PDF SHA-256 integrity, not audit completeness or production certification.
