# chio-risk-comptroller

Checks risk-comptroller report facility lifecycle, coverage,
premium, actuarial limits, capital, reserve ledgers, and appeals. Other Chio
proof verifiers compose these checks with their evidence graphs.

## Guarantees

`validate_risk_report` checks a typed report against the passport ID. The
report is an unsigned body: its signed path was removed (D2), so a valid
shape alone authorizes nothing and callers must not treat it as evidence.

`validate_risk_portfolio_reports` checks shared-facility accounting across
supplied reports. `try_validate_risk_evidence_refs` propagates failures from
the caller’s reference lookup; `validate_risk_evidence_refs` accepts an
infallible membership callback. Each reference check depends on that
callback’s authentication and evidence-role checks.

## Status

Implemented offline report validators. `[lib] test = false`; integration
tests provide coverage. Internal consistency checks execute no capital
instructions, payouts, or sanctions.

## Related

- [Architecture](ARCHITECTURE.md)
- [Protocol](../../../spec/PROTOCOL.md#643-transaction-passport-proof-root)
- [chio-enterprise-export](../chio-enterprise-export/README.md)
- [License](../../../LICENSE)
