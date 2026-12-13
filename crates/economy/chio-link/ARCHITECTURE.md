# chio-link architecture

## Responsibility and boundary

`ChioLinkOracle` owns configured rate resolution, an in-memory price cache,
mutable operator controls, and runtime health reports. `PriceOracle` exposes
`get_rate` and supported pairs. `OracleBackend` injects a source returning an
`ExchangeRate`. Applications supply configuration and authorize feed sources.

Conversion and evidence projection are separate functions. The crate returns
unsigned observations and does not mutate a grant budget or store a receipt.
Callers select trusted providers and reconcile conversions with authoritative
charging. The conversion body contains no signing key or signature.

## Structure

| Module | Responsibility |
| --- | --- |
| `lib` | Rate validation, backend selection, cache resolution and runtime controls. |
| `config` | Pair/feed policies, networks, egress configuration and validation. |
| `chainlink`, `sequencer` | Contract-backed price and L2 uptime RPC reads. |
| `pyth` | Hermes REST price observations and decimal-to-rational projection. |
| `cache` | Latest values and bounded rolling observations. |
| `circuit_breaker`, `convert` | Divergence checks and checked minor-unit conversion. |
| `control`, `monitor`, `reports` | Operator/report artifacts and health classification. |
| `source` | Local request-error source with sanitized display text. |

With `web3` disabled, Chainlink/sequencer module paths select disabled
implementations. Pyth and conversion remain usable. Configured Chainlink
construction or requests fail with `UnsupportedBackend`. Sequencer reads
without a configured uptime feed return `None`.

## Data and control flow

Constructors validate configuration. Injected backends must match configured
kinds when supplied. `get_rate` resolves the pair, samples system time, and
checks global pause, pair enablement, chain enablement, and sequencer state.
These checks run before cached values can be returned.

Cache resolution checks pair equality and source freshness. Stale cache entries
return an error unless a configured degraded override permits a larger age
window and additional margin. A missing cache entry triggers backend refresh.
A stale error normally propagates instead of implicitly refreshing.

Refresh first honors a forced backend. Otherwise it reads the primary and,
when configured/allowed for the pair, attempts the secondary. Two successful
reads must pass divergence policy. Secondary failure permits a valid primary.
Primary failure uses the available fallback. Accepted rates enter the cache.

## Trust and invariants

`ExchangeRate::ensure_fresh` rejects zero denominators, future update times,
and updates beyond `max_age_seconds`. Runtime/backend paths also check pair
identity. Low-level conversion does not call this freshness function itself.

Chainlink and sequencer RPC use the contract-backed Alloy transport and bounded
`HttpEgressContract` responses. Hermes HTTP dispatch uses the same egress
boundary, matches the requested feed ID, and validates the price/time shape.
Boundary register row 2 covers chain consensus and row 4 covers price feeds.
The Chainlink adapter relies on the RPC provider and the underlying chain
read. The Pyth adapter trusts the configured Hermes provider and does not
verify Pyth signatures. Destination and freshness checks cannot establish
the truth of a reported price.

The cache limits observations by count and window. Its `twap` calculation is
an equal-weight arithmetic mean of normalized observations, rounded upward.
Unequal observation intervals receive equal weights. Cache/control state is
held under Tokio read/write locks and disappears when the process exits.

`convert_units` checks scales, denominator, multiplication, margin application,
and `u64` result width, rounding both conversion and margin upward.
`to_conversion_evidence` checks freshness and rate width, then copies caller
costs and currencies into an unsigned `OracleConversionEvidence` body.
It accepts the supplied converted amount without recalculating it.
`chio_web3::anchors::validate_oracle_conversion_evidence` checks currency
alignment and recomputes that amount from the rate and currency scales.
It rounds up once and has no margin input. Keep budget margins separate.

## Dependencies

`chio-core` supplies the oracle evidence contract. `chio-egress-contract` owns
HTTP destination, redirect, DNS, and response-bound checks. Optional Alloy
packages and Tower implement Chainlink JSON-RPC. Reqwest implements Hermes.
Tokio supports asynchronous I/O and state locks. Serde/JSON encode operator
artifacts and decode feed data. `thiserror` defines typed oracle failures.

## Verification

Use `cargo test -p chio-link` and `cargo test -p chio-link --no-default-features`.
Runtime tests inject backends to check pair/freshness mismatch, divergence,
pauses, fallback controls, and degraded mode. Cache tests check rolling
observations and averaging. Conversion tests check scales, margin and ceiling
rounding. `conversion_evidence_is_an_unsigned_body` checks the exact fields,
verifies the conversion arithmetic and rejects extra key or signature fields,
including null values. RPC tests use loopback servers and can skip when binding is
unavailable. Integration smoke tests cover rate helpers and default config.
These local fixtures do not establish independent feed correctness.

[README](README.md) · [Web3 artifacts](../chio-web3/README.md)
