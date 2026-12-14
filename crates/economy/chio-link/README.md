# chio-link

`chio-link` resolves exchange rates for cross-currency budget decisions.
`ChioLinkOracle` reads Chainlink or Pyth behind `OracleBackend`, maintains an
in-memory cache, applies operator and sequencer controls, and exports rate
observations. Conversion helpers turn rates into minor-unit costs.

## Usage

This offline example separates the converted amount from the budget margin.

```rust
use chio_link::{convert::convert_supported_units, ExchangeRate};

fn main() -> Result<(), chio_link::PriceOracleError> {
    let rate = ExchangeRate {
        base: "ETH".into(), quote: "USD".into(),
        rate_numerator: 300_000, rate_denominator: 100,
        updated_at: 1_000, fetched_at: 1_010,
        source: "example".into(), feed_reference: "offline-observation".into(),
        max_age_seconds: 60, conversion_margin_bps: 200,
        confidence_numerator: None, confidence_denominator: None,
    };
    rate.ensure_fresh(1_020)?;
    let original = 1_000_000_000_000_000;
    let cost = convert_supported_units(original, &rate, 0)?;
    let budget = convert_supported_units(original, &rate, rate.conversion_margin_bps)?;
    assert_eq!(budget, 306);
    let evidence = rate.to_conversion_evidence(original, "ETH", "USD", cost, 1_020)?;
    assert_eq!(evidence.converted_cost_units, 300);
    assert_eq!(evidence.cache_age_seconds, 10);
    Ok(())
}
```

At 3,000 USD per ETH, 0.001 ETH converts to 300 cents. A 2% budget
margin raises the budget estimate to 306 cents. The Web3 validator
recomputes the conversion without a margin, so the evidence records 300.
The caller checks freshness separately from conversion arithmetic.

## Features

| Feature | Default | Effect |
| --- | --- | --- |
| `default` | Yes | Enables `web3`. |
| `web3` | Yes | Enables Alloy Chainlink RPC and sequencer reads. Disabling this feature keeps Pyth, cache and conversion available. Chainlink requests then return `UnsupportedBackend`. |

## Guarantees

`ChioLinkOracle` enforces configured pause, chain, and sequencer controls before
cache or backend resolution. Backend responses must match the configured pair
and pass `ExchangeRate::ensure_fresh`. When both source reads succeed, the
circuit breaker rejects excessive divergence. Secondary-source failure permits
an otherwise valid primary result.

`convert_units` uses checked `u128` arithmetic and ceiling rounding for costs
and margins. `to_conversion_evidence` checks freshness and rate width, then
copies the supplied cost and currency fields into an unsigned body. The
authority label names the oracle runtime. It provides no proof of feed
authenticity.

## Status

Chainlink and Hermes HTTP adapters, injected backends, runtime reports, and
operator overrides are implemented. Cache and overrides live in process memory.
Network adapters enforce `HttpEgressContract`. Callers choose trusted providers
and reconcile charges. As described in boundary register rows 2 and 4,
Chainlink reads depend on the RPC provider and chain consensus. The Pyth
adapter reads Hermes observations without verifying Pyth signatures.

## Related

- [Architecture](ARCHITECTURE.md)
- [Protocol trust-control contract](../../../spec/PROTOCOL.md#9-trust-control-contract)
- [Web3 evidence validators](../chio-web3/README.md)
- [Egress contract](../../protocol/chio-egress-contract/README.md)
- [License](../../../LICENSE)
