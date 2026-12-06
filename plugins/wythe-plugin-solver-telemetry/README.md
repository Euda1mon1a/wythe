# `wythe-plugin-solver-telemetry`

First-party optional Wythe plugin (`entry_points(group="wythe.plugins")`, `supported_zooms=(2,)`) providing `Z=2` Solver Interior trajectories (`solver-interior-z2` plugin view and `wythe_solver_telemetry` MCP tool), portfolio worker attribution, constraint-brick Hopfield/Ising energy heat, LNS frustration transfer arcs ($\Delta E_A < 0 \land \Delta E_B > 0$), and opt-in soft-slack `INFEASIBLE` diagnostics (`automated_security_audit=False`).

## Epistemic Telemetry Tiers & `Z=2` Solver Interior

- **Tier 1 (`stock_log`):** Works out of the box on unmodified `log_search_progress=true` CP-SAT logs (`maximize` ceiling vs. `minimize` floor bound orientation, keeping the best incumbent stationary `schedule_moved=false` during pure `#Bound` tightenings through `OPTIMAL` proof). Strictly emits `bricks=[]` and leaves `changed_choices`, `forced_ripples`, and `frustration_transfers` empty (`0` rule bricks synthesized).
- **Tier 2 (`python_callback`):** Consumes passive callback JSONL passed via `wythe watch-solver --telemetry-jsonl <path>` (or inline JSONL lines in `--log`) to attach per-keyframe `changed_choices`, `forced_ripples`, constraint-brick `bricks` energies/deltas/soft-slack violations, LNS `lns_accepted`/`lns_trials` rates, and `frustration_transfers` arcs.
- **Tier 3 (`cpp_instrumentation`):** Consumes `2–4 Hz` conflict/branch heartbeats (`conflicts_hz`, `branches_hz`) and Ising/Hopfield macro-spins $m_k \in [-1, +1]$ (`macro_spins` or `brick.macro_spin`).
- **Permalink, Pacing & Provenance:** Deep-links via `#...&chronicle=<id>&phase=<idx>&interior=1&sstep=<n>` (`sstep` 0-based `0..512`). The `Z=2` HUD supports `1x`, `0.25x` (default), and `0.1x` slow-motion playback and shows `source_line` / `source_label` provenance on every keyframe.

## JSONL `incumbent_snapshot` Event Contract

Pass one JSON object per line in `--telemetry-jsonl <path>` (or via `wythe_solver_telemetry(telemetry_jsonl_path=...)`). Snapshot matching recognizes `"event"` values `"incumbent_snapshot"`, `"incumbent"`, and `"solution_snapshot"`:

| Field | Type / Bounds | Notes |
| :--- | :--- | :--- |
| `event` | `"incumbent_snapshot"` \| `"incumbent"` \| `"solution_snapshot"` | Triggers per-keyframe snapshot matching |
| `telemetry_tier` | `"python_callback"` \| `"cpp_instrumentation"` | Optional; inferred from Tier 2/3 fields when omitted |
| `solution_index` | `int >= 1` (aliases `step_index`, `step`) | 1-based incumbent index; falls back to nearest `(wall_time, objective)` when omitted |
| `wall_time` | `float >= 0.0` (alias `walltime`) | Elapsed solver wall time in seconds |
| `objective` | `float` (alias `objective_value`) | Incumbent objective value |
| `best_bound` | `float` (alias `best_objective_bound`) | Dual bound at snapshot time |
| `worker` | `str` (defaults to `"portfolio"`) | Portfolio worker / subsolver name |
| `line_no` | `int >= 1` (optional) | Fallback source log line number when stock log line numbers are absent |
| `changed_choices` | `list[str]` (up to 24, `<= 160` chars each) | Decision assignments changed in this incumbent |
| `forced_ripples` | `list[str]` (up to 24, `<= 160` chars each) | Downstream variables/constraints forced by `changed_choices` |
| `bricks` | `list[object]` (alias `brick_energies`; up to 32/keyframe) | Objects with `brick_id` (or `id`), `label`, optional `node_id`, `energy`, `delta_energy`, optional `normalized_heat` (`0..1`), optional `macro_spin` (`-1..1`), `soft_slack_violation` (`>= 0`) |
| `frustration_transfers` | `list[object]` (up to 24/keyframe) | Objects with `from_brick_id` (`from_brick`), `to_brick_id` (`to_brick`), `delta_from <= 0`, `delta_to >= 0`, optional `magnitude`, optional `coupling_weight` |

Standalone Tier 2/3 JSONL events are also accepted alongside snapshots: `lns_accepted` / `lns_trials`, `"event": "frustration_transfer"`, `"event": "soft_slack"`, `"event": "stall"`, `conflicts_hz`, `branches_hz`, and `macro_spins` (`{brick_id: spin}`).

```json
{"event":"incumbent_snapshot","telemetry_tier":"python_callback","solution_index":2,"wall_time":0.242,"objective":135,"best_bound":145,"worker":"portfolio","changed_choices":["slot_03: staff_b -> staff_c"],"forced_ripples":["slot_04: forced rest (staff_c)"],"bricks":[{"brick_id":"rule_cap","label":"Capacity rule","energy":10.0,"delta_energy":-10.0,"soft_slack_violation":0.0},{"brick_id":"rule_fair","label":"Fairness rule","energy":18.0,"delta_energy":6.0,"soft_slack_violation":3.0}],"frustration_transfers":[{"from_brick_id":"rule_cap","to_brick_id":"rule_fair","delta_from":-10.0,"delta_to":6.0,"coupling_weight":1.0}]}
```

## CLI & MCP Usage

- Replay or tail with `wythe watch-solver /path/to/repo --log artifacts/solve.log --telemetry-jsonl artifacts/telemetry.jsonl --publish-viewport --server-url <wythe-server-url>` (or pass `--once` / `--follow` and `--kit <stage-map.json>`; see [solver-chronicle README](../wythe-plugin-solver-chronicle/README.md) for all flags).
- Query directly via MCP: `wythe_solver_telemetry(target="<slug>", solve_log_path="...", telemetry_jsonl_path="...", run_index=1)`.
