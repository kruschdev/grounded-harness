# Changelog

All notable changes to `krusch-grounded-harness` are documented in this file.

## [0.2.3] - 2026-12-31

### Hardening & Reliability (Dual-Audit Convergence)

- **Session Engine & Concurrency (`src/grounded-session-engine.js`, `src/mcp.js`)**:
  - Fenced session restarts, read-memo hydration, post-commit tracker refreshes, and `verifyStop` retries with `session_generation`, `mutation_rev`, and `outcome_seq` ordering.
  - Hardened `evaluateMutationStallGuard` and re-grounding interactions: revoking invalidated implicit `CREDIT_INLINE_VERIFY` credit re-evaluates stall state from `prevMutationStall` without losing unchanged `passed_cases` streaks or promoted `UNKNOWN_COMMIT` mutation accounting, while preserving explicit `verification_passed: true` and genuine numeric progress resets.
  - Reconciled concurrent double re-grounding across recursive `verifyStop` snapshots and guarded plain digest-map alias resolution (`current_file_digests` / `currentFileDigests`).
  - Refined `POLICY_ABSTENTION_RE` under zero-LLM O(N) lexical boundaries: rejects completed-action subject clauses and direct coordinated completed verbs while preserving coordinated noun-modifier participles, filenames, adverb-led participial paths with atomic-equivalent boundaries, passive modifiers, and explicit `being` / `to be` passive phrases.
  - Added deep-nesting validation guards, clean rejection propagation on throwing subprocess maskers, and linear-time Rust `#[cfg(test)]` scanning.

- **Authorization Drift, PrismGuard & Rule Synthesizer (`src/auth-drift-guard.js`, `src/trace-rule-synthesizer.js`)**:
  - Hardened POSIX stdin path normalization (including `/proc/thread-self/fd/0` while preserving literal `./-` script paths) and interpreter/SQL-client flag parsing across `python`, `node`, `bun`, `deno run`, `ruby`, `perl` (`-0`/`-l` octal clusters, `-C`, `-M`/`-m`), `php` (`-f`/`-F`/`-r`/`-R`), `psql`, `mysql`/`mariadb`, `sqlcmd`, and `bq query`.
  - Preserved tainted arguments across `echo -e \c`, `printf %b \c`, unconsumed `printf` args, lossy numeric format specifiers, and unquoted process substitutions (`<(`/`)>`).
  - Hardened SQL over-collection clause boundary detection (`prevCanPrecedeColumnExpr`, SQLite `ISNULL`/`NOTNULL`/`NOT NULL`, signed `LIMIT`/`OFFSET` bitwise expressions).
  - Unified PrismGuard outbound target traversal with separate `inEndpointContext` tracking (resetting destination context inside per-recipient `templateData` while keeping destination context under endpoint keys like `webhook_url` and `endpoint`), shared `*_list`/forward recipient patterns, structured sender contact wrappers (`emailAddress`), and destination-nested sender-list arrays.
  - Hardened `GH-EVO-03` Bash scanning for adjacent arithmetic keywords (`then((`, `do((`, `elif((`, `else((`, `for((`), `#` comments inside double-quoted `$(...)`, and even-backslash comment boundaries.

- **Turn-0 Compiler, Scale Policy & Transport (`src/grounding-compiler.js`, `src/scale-policy.js`, `src/delta-tool-gate.js`, `src/server.js`, `bin/krusch-grounded-harness.js`)**:
  - Hardened deterministic Turn-0 schema compilation, prefix-hash consistency on `>64 MiB` files, scale-profile trial resets, delta-tool-gate replay validation, and HTTP workspace containment.

### Verification

- Expanded automated test suite from `44` to `179` passing tests (`21` suites, `0` failures, `0` skipped) across all invariants (`INV-GH-01..INV-GH-15`), `doctor` (`11/11`), `bench`, and `krusch-lego audit` (`0` findings).

## [0.2.2] - 2026-12-27

- Initial v0.2.2 release with Turn-0 workspace grounding, scale-aware execution presets, SQLite WAL session memory, 7-tool 4-boolean stdio MCP server, DART boundary repair, PrismGuard session lifecycle, and Meta-Harness evolved rule synthesis.
