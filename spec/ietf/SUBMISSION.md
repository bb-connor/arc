# Individual Internet-Draft working package

**The Chio Protocol: A Post-Quantum Foundation for Agentic Computing**

The working revision is `draft-whelan-chio-protocol-00`, dated December 12, 2026, with intended status Standards Track. Exact [Datatracker document](https://datatracker.ietf.org/api/v1/doc/document/?name=draft-whelan-chio-protocol) and [submission](https://datatracker.ietf.org/api/v1/submit/submission/?name=draft-whelan-chio-protocol) lookups both returned zero records at 18:49 UTC that day. The precursor's proposed revision increment assumed an earlier posting. Recheck the records before posting. This package has no submission, adoption or publication status.

## Edition inputs

Edit `draft-whelan-chio-protocol.md` and the appendix generator sources. The reviewed corpus is `vectors/signing-wrapper-v2.json`. For one edition use all four generated files from the same commit.

| Suffix | Purpose |
|---|---|
| `-00.xml` | Expanded RFCXML v3 for author review |
| `-00.prepped.xml` | Reader import with assigned anchors and numbering |
| `-00.txt` | Plain text |
| `-00.pdf` | Paginated rendering |

The reader should distinguish a local edition by commit and checksum even when its Internet-Draft revision is unchanged. Regenerate its data and downloads together whenever the source, date or generated appendices change.

## Local verification

Use kramdown-rfc 1.7.43, xml2rfc 3.34.1 with PDF support, WeasyPrint 70.0, idnits 3.1.0, Python 3, ripgrep, Fontconfig and Poppler. Keep the bundled fonts and the repository's legacy binding fixtures available for regression tests. See [vector instructions](vectors/README.md) for the additional cryptographic checks.

```sh
make -C spec/ietf
make -C spec/ietf check
make -C spec/ietf submission-check
python3 -B spec/ietf/vectors/verify.py
node spec/ietf/vectors/check-appendix.mjs
node spec/ietf/vectors/check-approval.mjs
```

Both make checks are local. They compare fresh expanded XML and text, prepped XML excluding prepTime, extracted PDF text and rasterized pages. They check font pins, writer diagnostics, column widths and idnits. Only submission-check treats a stale document date as fatal. The cryptographic checks are separate from document rendering.

## Author review before any posting

Resolve the [claim and compatibility review](CLAIMS.md), confirm the actual date and revision, and verify the author's contact information, intellectual property declarations and intended status. An earlier checklist recorded the owner's answer on known patents as “None that I am aware of.” That answer predates this edition. The author must review disclosure obligations for this text. Submission and release require separate authorization.
