# a8ag-3: rusqlite 0.41 with per-connection step-budget and authorizer guards

Phase A, MEDIUM priority, on main (MAIN-GREEN follow-up to a8ag-2). Size **M to L**. Owner WS4. Steward-written 2026-12-12. Start from main after a8ag-2. Inspect the parked `fb062950da` (0.41.1) and `4d0de62814` (composed-baseline) as reference diffs. Preserve the certified SQLite build and all intervening changes.

## 1. Why

a8ag-2 targets RUSTSEC-2026-0459 by moving the vendored fork's `libsqlite3-sys` to 0.39 (option D). Upstream rusqlite 0.41 also carries #1899, a use-after-free fix that makes every hook setter take `&mut self`. chio-store-sqlite installs step budgets and fail-closed authorizers inside open transactions at about 15 production sites:
- `walk.rs` `StepGuard`;
- `SqlWorkBudget`;
- `SessionSqlWork`;
- `SqlMutationScope`;
- the compaction `Scope`.

With `&mut self` hook setters, those sites cannot install hooks through the shared borrow a transaction holds. The fork cannot move to 0.41 until the guards are redesigned.

## 2. Design (the worker's option A, ruled)

- **Install once.** Each connection installs its progress handler and authorizer ONCE, at open, before any transaction. They read a per-connection shared guard cell.
- **Arm and disarm.** A guard (the existing scope types) arms the cell on creation with its budget or policy, and disarms it on drop. Arming a cell that is already armed is refused (no nesting unless the type allows it explicitly), so states cannot overlap.
- **Fail closed.**
  - A poisoned cell refuses every statement. Explicitly invalidate the connection on unwind while armed, including a panic outside the cell lock. Block reuse before prepare and execution, even for short statements that never invoke the progress handler.
  - An unarmed cell lets the authorizer apply the connection's base policy, which is the strictest one, never "allow all".
  - The progress handler interrupts when the budget is exhausted, exactly as today.
- **Statement lifetime.** A prepare-time authorizer alone cannot enforce a policy change on a previously prepared statement. Scope every handle to its policy, flush or isolate the statement cache at policy transitions and prevent a checked-out statement from surviving its scope. Exercise cached statements such as `receipt_query_snapshot/walk.rs:402` under two distinct scopes.
- **No hook is installed or replaced inside a transaction.** A debug assertion and a test enforce this.

## 3. Tests (negative tests required)

- `poisoned_guard_cell_refuses_every_statement`
- `guard_armed_in_one_transaction_does_not_leak_into_the_next`
- `authorizer_refusal_survives_the_per_connection_install`
- `step_budget_exhaustion_still_interrupts_the_walk`
- `nested_arm_without_explicit_allowance_is_refused`
- `unarmed_connection_applies_the_base_policy`
- `cached_statement_cannot_cross_authorizer_scopes`
- `panic_outside_cell_lock_invalidates_short_statement_execution`
- The full chio-store-sqlite suite and every other rusqlite store suite runs on the lane (the list comes from `cargo tree -i rusqlite`).

## 4. Acceptance

- The fork is on upstream 0.41.x with #1416 delta 1 re-applied, delta 2 covered by upstream #1925 and the original regression tests retained, and the patch diff is in the PR.
- Inventory every production setter and connection factory by path. Confirm setters occur only at open. Separately account for test-only fault hooks and adapt fixtures to the mutable API.
- The tests above and every store suite pass.
- The cargo-vet delta is listed for chio-lead.

## 5. Must not change

The budgets' values, the authorizer policies, and the store schemas and behaviour.

## Review bar

Each item of the cards/README review bar applies, especially fail-closed behaviour, illegal states made unrepresentable (no overlapping arms), and a negative test per property.
