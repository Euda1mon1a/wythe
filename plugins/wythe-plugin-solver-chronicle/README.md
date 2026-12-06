# `wythe-plugin-solver-chronicle`

Optional companion plugin (`importlib.metadata.entry_points(group="wythe.plugins")`) adding a **phase-ordered 6-phase 3-tier solver chronicle**, passive live/offline log watcher (`wythe watch-solver` / `wythe-watch-solver`), and structured `MODEL_INVALID` / `INFEASIBLE` / search-pathology forensics over Wythe's domain-agnostic `ChronicleFrame[]` timeline primitive.

## Capabilities

1. **Unified Incremental `Live Watch <-> Replay` Parser (`log_parser.py`)**:
   - Single incremental line/event parser handling both live tailing (`--log <path>` or `--stdin`) and post-hoc replay (`CpSolverResponse.solve_log`, `CpModelProto` JSON/`.pbtxt`, and `CpSolverSolutionCallback` JSONL telemetry streams).
   - Recognizes upstream OR-Tools CP-SAT `log_search_progress=true` progress, presolve, symmetry, `ValidateCpModel`, portfolio worker, and `CpSolverResponse summary:` lines (`google/or-tools@100f66e6242ab8bf8d32feb8f3bf086db66ae2b5`).
2. **Six-Phase Causal 3-Tier Chronicle (`synthesizer.py`)**:
   - `[1.Load]` (`truth`): `reads_truth` preloads, `PolicyFieldConsumption` (`consumed` vs `bypassed` vs `unresolved`), and `TRUTH-001` empty-seed-table silent no-op risks.
   - `[2.Build]` (`manipulate`): `Variables -> Sequential Constraints -> Objective Tower` in AST registration order, flagging unwired exported constraint builders (`MANIP-003`) and `int(scale * weight) == 0` float-to-zero truncations (`MANIP-001`).
   - `[3.Presolve]` (`manipulate`): `Expand -> Presolve -> Symmetry` variable/constraint compression vs expansion bloat and presolve `INFEASIBLE` conflict neighborhoods.
   - `[4.Search]` (`manipulate`): Sequential multi-solver (`Solver 1 -> Solver 2`) and portfolio search (`CDCL`, `LP` cuts, `LNS`), tracking `best_bound` convergence toward `objective`.
   - `[5.Persist]` (`truth`): Post-solve validator `Truth`-read symmetry vs `[2.Build]` and `writes_truth` persistence (flagging auxiliary `OPTIMAL` masking primary `FEASIBLE` or omitted `(ObjectiveValue, BestObjectiveBound)` gap persistence).
   - `[6.Render]` (`display`): `Truth -> Manipulate -> Display` projection through HTTP routes into UI components (flagging optimistic `"Solved"` / `"Optimal"` badges omitting `FEASIBLE` bound-gap caveats).
3. **Structured 5-Class Log Forensics (`forensics.py`)**:
   - `model_invalid` (`[2.Build]` halt): `ValidateCpModel` (`lb > ub`, negative interval size, coefficient overflow) resolved to `Z=0` `file:line` + `[1.Load]` `Truth` table/column.
   - `presolve_infeasible` (`[3.Presolve]` halt): `Problem closed by presolve` + `INFEASIBLE` resolved to `Z=0` constraint bricks + 1-hop variable-sharing neighborhood.
   - `root_lp_infeasible` (`[4.Search]` root halt): Root LP / probing infeasibility (`conflicts: 0`, `branches: 0` after presolve) highlighting capacity-vs-demand `[1.Load]` `Truth` tables.
   - `assumption_core_or_missing_assumptions` (`[4.Search]` halt): `sufficient_assumptions_for_infeasibility` core attribution or un-assumed hard constraint highlight + opt-in soft-slack pass guidance.
   - `search_pathology` (`[3.Presolve]` / `[4.Search]` warning): Extreme coefficient ranges (`[1e+00, 1e+12]`), `>5x` presolve expansion blowups, and prolonged zero-incumbent / zero-LNS-acceptance stalls.

4. **Solver Kit Stage Maps & Passive OTLP Trace Correlation (`kit_stages.py`, `otel_correlator.py`)**:
   - Declare a pipeline in `--kit <stage-map.json>` (`Follow a solve`) and bind stages onto real scanned `TruthAtlasReport` nodes and edges (see [User Guide](../../docs/user-guide.md)).
   - Pass `--otel-trace` (OTLP JSON `resourceSpans`, Jaeger JSON `data[].spans[]`, or span JSONL) with `--trace-id` / `--run-id` isolation, automatic secret and SQL literal redaction, and validated `--jaeger-url` / `WYTHE_JAEGER_URL` deep links.
   - **OTel span attributes:**
     - Run isolation (`--run-id`): checks `wythe.run_id`, `solver.run_id`, or `run_id` in OTLP/Jaeger span attributes (and `attributes["wythe.run_id"]` or top-level `run_id` in flat span JSONL).
     - Stage pinning: checks `wythe.stage` in OTLP/Jaeger/JSONL span attributes (or top-level `wythe_stage` in flat span JSONL) against kit `stage_id`, alongside `otel_span_names` substring matches (`otel_correlator.py` reads `wythe.stage`, not `solver.stage`).
     - Multi-trace isolation & redaction: when multiple `trace_id` values exist without `--trace-id` or `--run-id`, traces are never blended; sensitive keys (`authorization`, `cookie`, `token`, `secret`, `password`, etc.) redact to `[REDACTED]` and SQL literals in `db.statement` / SQL attributes scrub to `'?'` / `?`.

## CLI Reference (`wythe watch-solver` / `wythe-watch-solver`)

Invoke via `wythe watch-solver [TARGET] [OPTIONS]` (or standalone `wythe-watch-solver`):

| Flag | Purpose |
| :--- | :--- |
| `target` / `--target` | Target slug or filesystem path (positional or option) |
| `--profile` | Stack profile slug or `auto` (default) |
| `--log <path>` / `--stdin` | Passive CP-SAT log file path or `stdin` stream (mutually exclusive) |
| `--once` / `--follow` | Single-pass offline replay (default) vs. live stream tailing |
| `--follow-timeout <sec>` | Idle tail timeout in seconds while following |
| `--max-follow-seconds <sec>` | Overall wall-clock bound in seconds while following |
| `--cp-model-proto <path>` | Read-only `CpModelProto` JSON or `.pbtxt` artifact |
| `--cp-solver-response <path>` | Read-only `CpSolverResponse` JSON or `.pbtxt` artifact |
| `--telemetry-jsonl <path>` | Passive Tier 2/3 JSONL telemetry stream (forwarded to `wythe-plugin-solver-telemetry` when installed) |
| `--kit <path>` / `--stage-map <path>` | Declarative Solver Kit JSON stage blueprint |
| `--otel-trace <path>` | Passive OTLP JSON, Jaeger JSON, or span JSONL trace file |
| `--trace-id <id>` | Correlate only spans matching this OTel `trace_id` |
| `--run-id <id>` | Correlate only spans matching `wythe.run_id` / `solver.run_id` / `run_id` |
| `--jaeger-url <jaeger-base-url>` | Validated `http(s)` Jaeger UI base URL (or `WYTHE_JAEGER_URL`) |
| `--allow-external-artifacts` | Allow regular non-symlink companion files outside the repository root |
| `--timeline-id <id>` | Explicit chronicle timeline identifier |
| `--phase-index <n>` | Explicit active phase index (`0..N`) |
| `--session-id <id>` | Browser viewport session ID for multi-tab scoping |
| `--publish-viewport` | Publish `ViewportCommand` and `ChronicleFrame[]` over SSE |
| `--server-url <wythe-server-url>` | Running Wythe server base URL (or `WYTHE_SERVER_URL`) |
| `--allow-remote-viewport` | Allow `--server-url` / `WYTHE_SERVER_URL` to target a non-loopback/non-private host |
| `--json` | Emit serialized chronicle JSON instead of human summary |
| `--disable-plugin`, `--allow-local-plugins`, `--plugin` | Core Wythe plugin trust/enable flags parsed before subcommand dispatch |

## Epistemic & Security Boundary

Strictly passive/read-only: `wythe-plugin-solver-chronicle` never imports or executes target repository code or solvers, enforces non-symlink regular-file and `is_relative_to` containment on companion inputs, and keeps `Z=0` `wythe gate` `content_digest` values invariant.
