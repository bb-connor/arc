# Vector sources

Fetched once on 2026-12-11 and checked before vendoring. Nothing here is
fetched at build or test time. `MANIFEST.sha256` pins the vendored bytes.

## NIST ACVP-Server

Repository `usnistgov/ACVP-Server`, commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc` (master, 2026-12-01). Each upstream
file is `gen-val/json-files/<name>/internalProjection.json`, trimmed with:

```sh
python3 -I scripts/trim-pq-acvp-vectors.py --in <upstream internalProjection.json> --kind <kind> --out <vendored file>
python3 -I scripts/trim-pq-acvp-vectors.py --in <upstream internalProjection.json> --kind <kind> --out <vendored file> --check
```

Trimming rule: keep the test groups of the one parameter set (ML-DSA-87 or
SLH-DSA-SHA2-256s). For sigGen and sigVer a kept group must also have
`signatureInterface == "external"`, `preHash == "pure"` and no `externalMu`.
keyGen groups have no interface field and keep every group of the parameter
set. Nothing else in the file changes. A dropped group is counted under the
first reason that applies, in the order: other parameter set, internal
interface, pre-hash, external mu.

| Vendored file | Upstream `<name>` | `--kind` | Upstream SHA-256 | Groups kept | Cases kept | Dropped: other parameter set | Dropped: internal interface | Dropped: pre-hash | Dropped: external mu |
|---|---|---|---|---|---|---|---|---|---|
| `acvp/ML-DSA-keyGen-FIPS204.json` | `ML-DSA-keyGen-FIPS204` | `mldsa-keygen` | `d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c` | 1 | 25 | 2 | 0 | 0 | 0 |
| `acvp/ML-DSA-sigGen-FIPS204.json` | `ML-DSA-sigGen-FIPS204` | `mldsa-siggen` | `ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6` | 2 | 30 | 16 | 4 | 2 | 0 |
| `acvp/ML-DSA-sigVer-FIPS204.json` | `ML-DSA-sigVer-FIPS204` | `mldsa-sigver` | `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a` | 1 | 15 | 8 | 2 | 1 | 0 |
| `acvp/SLH-DSA-keyGen-FIPS205.json` | `SLH-DSA-keyGen-FIPS205` | `slhdsa-keygen` | `37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592` | 1 | 10 | 11 | 0 | 0 | 0 |
| `acvp/SLH-DSA-sigGen-FIPS205.json` | `SLH-DSA-sigGen-FIPS205` | `slhdsa-siggen` | `88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347` | 2 | 14 | 66 | 2 | 2 | 0 |
| `acvp/SLH-DSA-sigVer-FIPS205.json` | `SLH-DSA-sigVer-FIPS205` | `slhdsa-sigver` | `fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0` | 1 | 14 | 33 | 1 | 1 | 0 |

Notes on the kept cases:

- ML-DSA sigGen keeps one deterministic group (15 cases, `rnd` = 0) and one
  group with a supplied `rnd` (15 cases). Both carry the expanded private key.
- ML-DSA sigVer has one case with an empty context (tcId 72); aws-lc-rs runs
  that one, and `fips204` and `ml-dsa` run all 15.
- SLH-DSA sigGen keeps one deterministic group (7 cases) and one group with
  `additionalRandomness` (7 cases).
- The upstream SLH-DSA files are marked `isSample: true`; the ML-DSA files are
  not. The models keep the field.

## C2SP Wycheproof

Repository `C2SP/wycheproof`, commit `c0cfeee0654850a5f407628a00381e6e685227cd`
(main, 2026-11-29). Vendored unmodified.

| Vendored file | Upstream path | SHA-256 | Groups | Cases |
|---|---|---|---|---|
| `wycheproof/mldsa_87_sign_seed_test.json` | `testvectors_v1/mldsa_87_sign_seed_test.json` | `6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e` | 42 | 96 |
| `wycheproof/mldsa_87_verify_test.json` | `testvectors_v1/mldsa_87_verify_test.json` | `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14` | 26 | 241 |

`testvectors_v1/` has no SLH-DSA file at that commit. The ML-DSA-87
`sign_noseed` file (expanded private keys) is not vendored; the suite stores
seeds.

The sign-from-seed file holds 17 cases flagged `Internal` that give the message
representative `mu` instead of a message; `ml-dsa` runs those through
`sign_mu_deterministic`, and `fips204` runs every case that has a message. No
case in either file is marked `acceptable`.
