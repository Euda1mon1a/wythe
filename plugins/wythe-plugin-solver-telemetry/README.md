# wythe-plugin-solver-telemetry

First-party optional Wythe plugin providing `Z=2` Solver Interior trajectory, portfolio worker attribution, constraint-brick Hopfield/Ising energy heat, LNS frustration transfer arcs ($\Delta E_A < 0 \land \Delta E_B > 0$), and opt-in soft-slack `INFEASIBLE` diagnostics (`automated_security_audit=False`).

- **Tier 1 (stock logs):** Works out-of-the-box on unmodified `log_search_progress=true` CP-SAT logs (`maximize` and `minimize` bound directions, keeping the best incumbent stationary during pure `#Bound` tightenings through optimality proof).
- **Tier 2 (Python callback JSONL):** Attaches per-brick penalty energy deltas, frustration transfers, and LNS move statistics.
- **Tier 3 (C++ instrumentation JSONL):** Consumes `2–4 Hz` conflict/branch heartbeats and Ising/Hopfield macro-spins $m_k \in [-1, +1]$.
