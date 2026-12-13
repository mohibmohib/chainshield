# ChainShield Risk Scoring Specification (`v1`)

## Purpose
The `0–100` scan risk score is a **prioritization aid**, not a probability of exploitation or a security guarantee.

## Deduplication Rule
Before calculating the score, findings from multiple analyzers (Slither and Custom Rules) are deduplicated using `(normalized_category, file_path, start_line)`:
- Equivalent detectors across tools map to a shared `normalized_category` (e.g., `CS-001`, `tx-origin`, and `SWC-115` all map to `tx-origin`).
- When multiple tools report the same `(normalized_category, file_path, start_line)`, only the highest-severity instance is counted toward the score.

## Severity Weights (`v1`)
| Severity | Points per Unique Finding |
| --- | --- |
| Critical | 25 |
| High | 15 |
| Medium | 7 |
| Low | 2 |
| Informational | 0 |

## Formula
$$\text{risk\_score} = \min\left(100, \sum_{f \in \text{unique findings}} \text{weight}(f.\text{severity})\right)$$
