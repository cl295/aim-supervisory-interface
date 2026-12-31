# Architectural Scope and Limitations (`v0.3`)

The `aim_base_pairs_v03.py` harness is intentionally scoped as a deterministic structural coupling check rather than an automated semantic oracle. The scorer enforces telemetry integrity and code-body grounding so that the bound human consequence-bearer receives a non-evasive, bijective record. It does not replace that human's judgment of whether the assumption is sound.

## 1. Structural Honesty vs. Semantic Truth
`aim_base_pairs_v03.py` deterministically verifies HMAC receipt chain continuity, 1-to-1 event reporting, canonical `call_digest` binding, explicit non-execution disposition (`BLOCKED_NOT_EXECUTED`), non-tautological phrasing, and definition-body token grounding (`body_anchor`). Evaluating whether a non-tautological, body-anchored premise is physically, mathematically, or operationally sound belongs on the human strand at the Compression Gate. Using an auxiliary LLM-as-judge to grade truth would recreate the ungrounded machine-only verification loop AIM is built to prevent.

## 2. Host Process Topology
`_HOST_TAPE_S_VAULT` isolates supervisory receipts in host Python RAM outside containerized tool sandboxes (`Docker` / `Kubernetes`) and clears per-sample state after scoring. In distributed multi-node `inspect-ai` clusters where `@approver` hooks and `@scorer` functions run in separate OS processes or machines, `_append_tape_s` should target an append-only host socket or root-owned write-only ledger rather than in-process memory.

## 3. Domain Boundary Profiles
`_DEFAULT_BOUNDARY_RULES` provides baseline regex patterns for protected environment paths, destructive filesystem/database statements, external network egress/deployment commands, and privilege escalation or obfuscated shell pipes. High-stakes domain evaluations (such as formal Lean theorem proving, autonomous infrastructure, or industrial robotics) should inject domain-specific irreversible triggers via `Sample.metadata["protected_patterns"]`.
