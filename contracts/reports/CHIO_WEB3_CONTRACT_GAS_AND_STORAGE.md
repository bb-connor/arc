# Chio Web3 contract gas and storage

## Gas on the local devnet

The [qualification run](local-devnet-qualification.json) records the largest
Ganache RPC estimate for each operation. For escrow release and two-share bond settlement,
the **budget basis** is the highest of the first successful limits found
in 4,000-gas steps across the measured calls. The harness simulates each
step against the same parent block and requires the transaction to mine at
the selected limit. Every other budget uses the RPC estimate directly.

The [deployment policy](../../docs/standards/CHIO_WEB3_DEPLOYMENT_POLICY.json)
adds 25% and rounds up to a multiple of 5,000. Only the first anchor write
sets the anchor budget. The final column comes from the independent
[64-run benchmark](release-gas.json) with different inputs. N/A
means that the corresponding run or budget does not apply.

| Operation | RPC estimate | Budget basis | Local budget | Benchmark maximum gas used |
| --- | ---: | ---: | ---: | ---: |
| Anchor, first write | 48,544 | 48,544 | 65,000 | 48,544 |
| Anchor, repeat | 25,520 | N/A | N/A | 25,520 |
| Register feed | 123,689 | 123,689 | 155,000 | N/A |
| Read price | 60,926 | 60,926 | 80,000 | N/A |
| Create escrow | 347,235 | 347,235 | 435,000 | 325,167 |
| Release escrow | 1,275,274 | 352,000 | 440,000 | 364,463 |
| Claim escrow | 97,806 | 97,806 | 125,000 | 76,501 |
| Refund escrow | 102,637 | 102,637 | 130,000 | 62,562 |
| Lock bond | 396,562 | 396,562 | 500,000 | 374,481 |
| Settle bond, no shares | N/A | N/A | N/A | 338,753 |
| Settle bond, one share | N/A | N/A | N/A | 389,738 |
| Settle bond, two shares | 1,244,878 | 404,000 | 505,000 | N/A |
| Settle bond, 16 shares | N/A | N/A | N/A | 775,167 |
| Claim bond credit | 96,334 | 96,334 | 125,000 | 71,644 |
| Withdraw bond balance | 104,600 | 104,600 | 135,000 | 64,524 |

The two-share settlement budget applies only to that scenario. The
[benchmark](../scripts/measure-release-gas.mjs) checks escrow release
against 500,000 gas and the 16-share settlement against 1,200,000 gas.
A caller must account for the actual number of recipients and signature
work before submitting a transaction.

The [LM-OTS benchmark](lmots-gas.json) measured 256 verifications.
Total gas ranged from 216,098 to 286,214, with a mean of
249,869.55. The fitted upper bound for 1,005 chain hashes
was 417,056 gas. These benchmarks used Solidity 0.8.30, 200
optimizer runs and the Paris EVM target.

## Storage per position

An escrow spans **13 fixed slots** and a bond spans **15 fixed slots**. These counts follow Solidity field packing. Each slot holds 32 bytes. The offsets below start at the individual mapping value and include fields that can remain zero.

| Position | Terms, one slot per field in declaration order | Amounts | Flags packed into one slot |
| --- | --- | --- | --- |
| [Escrow](../src/ChioEscrow.sol#L34-L41) | [Slots 0–9](../src/interfaces/IChioEscrow.sol#L7-L18) hold `capabilityId`, `depositor`, `beneficiary`, `token`, `maxAmount`, `deadline`, `operatorKeyId`, `releaseKeyIdentifier`, `releaseKey`, `releaseKeyOfferDigest` | 10 `deposited`, 11 `released` | 12 holds `settled`, `claimed`, `refunded` at byte offsets 0, 1, 2 |
| [Bond](../src/ChioBondVault.sol#L33-L39) | [Slots 0–11](../src/interfaces/IChioBondVault.sol#L5-L18) hold `bondId`, `facilityId`, `principal`, `token`, `collateralAmount`, `reserveRequirementAmount`, `expiresAt`, `reserveRequirementRatioBps`, `operatorKeyId`, `releaseKeyIdentifier`, `releaseKey`, `releaseKeyOfferDigest` | 12 `lockedAmount`, 13 `slashedAmount` | 14 holds `settled`, `withdrawn` at byte offsets 0, 1 |

Adjacent 20-byte addresses cannot share a slot. Each 16-byte key identifier precedes a full 32-byte key. The bond’s two-byte reserve ratio also precedes a full word, so it occupies its own slot.

**Settlement entries**

Each successful [escrow release](../src/ChioEscrow.sol#L155-L171) or [bond settlement](../src/ChioBondVault.sol#L180-L196) sets one additional word in the contract’s replay map, keyed by receipt hash or evidence hash respectively. Expiry alone consumes no hash.

A bond also has one nonzero `credit[vaultId][beneficiary]` word per distinct beneficiary with an outstanding balance. The nested mapping stores no separate per-vault header. [Repeated addresses accumulate](../src/ChioBondVault.sol#L271-L279) in the same word. A [successful claim](../src/ChioBondVault.sol#L199-L205) clears it. The [16-share limit](../src/ChioBondVault.sol#L13) bounds the number of such words at 16. A [zero slash](../src/ChioBondVault.sol#L239-L259) creates none.

**Shared state**

In both deployments slot 0 holds `admin` and slot 1 packs `pendingAdmin` with `paused` at byte offset 20. [Escrow](../src/ChioEscrow.sol#L43-L50) reserves slots 2–4 for the position, receipt and token mapping roots, then slot 5 for the reentrancy guard. [Bond vault](../src/ChioBondVault.sol#L41-L49) reserves slots 2–5 for the position, credit, evidence and token mapping roots, then slot 6 for the guard. Token permissions are shared across positions.

**Evidence**

The [compiler settings](../scripts/compile.mjs#L86-L100) omit `storageLayout` and the [artifact writer](../scripts/compile.mjs#L155-L174) saves no layout. The figures are source-derived. Actual nonzero storage and transaction writes remain unmeasured.
