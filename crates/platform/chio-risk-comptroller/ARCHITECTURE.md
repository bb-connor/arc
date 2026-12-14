# chio-risk-comptroller architecture

## Responsibility and boundary

`RiskComptrollerReport` represents a risk authority report for a transaction
passport/order/subject. It contains facility state and transitions,
coverage, reconciliation, premiums, actuarial evidence, insurance copy,
capital decomposition/instructions, reserve and sanction ledgers, appeals,
and asserted verified claims. Most fields are private; ID, order, subject,
and the claim accessor are public. The report is an unsigned body: its
signed path (`chio.risk.comptroller-report.v1`) was removed under D2, and a
report carrying a `signature` member is refused as an unknown member.

The library supplies report consistency, portfolio, and reference checks. A
shape-valid report authenticates nothing and cannot by itself authorize a
risk decision. Callers authenticate passport roots, choose risk-authority keys, and
resolve external evidence. No pricing engine, fund custody, payout executor,
or sanction enforcement exists here.

## Structure

`lib.rs` defines report types and validates facility replay, coverage
identity, reconciliation, premium/payment references, actuarial backtests,
capital adequacy, instruction bindings, coverage claim scope, and
appeal/closure conditions. `ledger.rs` validates reserve and
sanction-reserve transitions. `evidence_refs.rs` checks referenced artifacts
through infallible or fallible callbacks. `validation_helpers.rs` is
included for shared validation utilities.

## Data and control flow

`validate_risk_report` checks a typed report against the passport.
`validate_risk_portfolio_reports` aggregates reports sharing
facility/currency and checks allocation and consumption. Reference
validation is a separate operation because the graph and artifacts belong to
the composing verifier.

## Trust and invariants

Typed report validation checks structure and arithmetic only. Callers use
a strict original-byte decoder first.

Reserve replay rejects duplicate entry IDs/receipt refs and repeated
terminal consumption of one reserve/claim. Reverse slashes require prior
slashes and cannot exceed them. Checked arithmetic preserves accounting
failures. Empty reserve ledgers are accepted when consumed reserve and
payout totals are zero. Fallible evidence callbacks propagate
decode/authentication errors; callbacks that merely report existence
establish only existence.

## Dependencies

`chio-transaction-passport` supplies passport bindings and shared domain
errors. `chrono` parses report/backtest timestamps. `serde`/`serde_json`
define strict report projection. Integration tests use `jsonschema` to
compare accepted report shapes with the published schema. No Cargo features
are declared.

## Verification

`tests/risk_comptroller.rs` validates the autonomous-commerce fixture and
mutates lifecycle, premium, capital, backtest, ledger, appeal, and
counterparty bindings. It checks refusal of the retired signature member,
portfolio excess,
double consumption, and evidence references. Run `cargo test -p
chio-risk-comptroller --test risk_comptroller`; the library unit-test target
is disabled.
