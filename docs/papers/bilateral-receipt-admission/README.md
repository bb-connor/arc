# Bilateral Receipt Admission (retired)

> **Notice (2026-12-11)**
>
> These claims in the paper no longer hold:
>
> - **BBS selective disclosure and hiding of receipt fields.** BBS is deleted
>   under chio-pq-1. A receipt presentation now reveals whole receipts to its
>   verifier and hides no field. See `spec/CHIO_SELECTIVE_DISCLOSURE.md`
>   ("Chio Receipt Presentations").
> - **Hidden-predicate proofs.** The only predicate was hard-coded. Nothing
>   proved it, and it is removed.
> - **The authoritative-signature and presentation-only split** (abstract,
>   sections 2 and 5). It assumed BBS for presentation beside Ed25519. Under
>   chio-pq-1 there is one signature scheme, ML-DSA-87, and a presentation is
>   a holder-signed statement over whole signed receipts. The same stance in
>   "What the note still offers" below no longer holds.
> - **"BBS stub-vs-real disambiguation" as an attack defeated** (abstract,
>   section 1 contributions, section 7). There is no BBS proof left to
>   disambiguate.
> - **The selective-disclosure module that projects receipts into a BBS
>   message vector** (section 5). It no longer exists.
>
> The paper's text below is unchanged. Whether to revise or withdraw it is
> pending.

Retired as of September 2026. This paper must not be circulated, submitted, or
cited. Its sources are kept only as a design note.

The verifier order, rejection-code taxonomy, wire format, and subject-digest
definition the paper describes do not match the shipped construction, and two
of the attacks it claims to defeat (single-lane witness compromise and
operator-attributed signer reuse) have no mechanism in the code. What it says
about the predicate is therefore not a description of Chio, and a reader who
checks one gate, one code, or one field name against the repository will find
it wrong.

The normative description of the predicate, its envelope, and its verifier is
[spec/CHIO_BILATERAL_COSIGN_INVOCATION.md](../../../spec/CHIO_BILATERAL_COSIGN_INVOCATION.md).
The surviving paper is [programmable-sovereignty](../programmable-sovereignty/README.md),
"Receiver-Owned Bilateral Admission for Cross-Organization Agent Tool Calls".
The family index is [docs/papers/README.md](../README.md).

## What the note still offers

Material worth carrying into the surviving paper once it has been rewritten
against the code: the contrast between build provenance and admission
provenance (section 1); the SCITT and COSE-receipt comparison (section 8);
rejection codes as protocol surface with signed denials (sections 3 and 6);
the attack-by-construction table format (section 7); and the
Ed25519-authoritative, BBS-presentation-only stance (sections 2 and 5). None
of it may be quoted as a description of the implementation.

## Sources

`paper.tex`, `sections/01` to `09`, `bib.bib`, and the last built `paper.pdf`
(2026-05-19). The sources build with
`pdflatex paper.tex && bibtex paper && pdflatex paper.tex && pdflatex paper.tex`
from this directory. Do not rebuild for distribution.
