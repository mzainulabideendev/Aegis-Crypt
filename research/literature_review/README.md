# Phase 1 — Cryptographic Literature Review

> **EXPERIMENTAL / INFORMATIONAL.** This review does not implement, approve, or
> certify any algorithm. It is a survey to inform future decisions.

- **Phase:** 1
- **Status:** Complete (review only)
- **Date:** 2026-12-01
- **Scope:** the cryptographic and engineering literature relevant to AegisCrypt's
  planned production platform
- **Author:** AegisCrypt maintainers (literature synthesis)

## Deliverables

| File | Contents |
|---|---|
| [`REPORT.md`](REPORT.md) | Main review across the requested topic areas, with assumptions and weaknesses |
| [`BIBLIOGRAPHY.md`](BIBLIOGRAPHY.md) | Dated, annotated references and evidence grading |
| [`COMPARISON_MATRIX.md`](COMPARISON_MATRIX.md) | Side-by-side comparison of candidate directions |
| [`OPEN_QUESTIONS.md`](OPEN_QUESTIONS.md) | What the literature does not settle |
| [`RECOMMENDATIONS.md`](RECOMMENDATIONS.md) | Recommendations and proposed follow-up work |

## Method

1. **Prioritize primary sources.** NIST FIPS/SP publications, IETF RFCs, and
   peer-reviewed papers take precedence over summaries and vendor material.
2. **Verify identifiers and dates.** For publications where a date or status could
   have changed (for example, NIST PQC standards and transition guidance), the
   official CSRC/RFC page was checked on **2026-12-01**. The check is recorded in
   the bibliography's *Access* column.
3. **Grade evidence.** Each source is tagged E1–E5 (see below). Synthesis and
   judgement are marked E5 and separated from sourced claims.
4. **State what is not known.** Open questions and limitations are recorded rather
   than filled with speculation.
5. **Do not overclaim.** A reference is cited for the specific result the source
   supports, not as a blanket endorsement of a construction.

## Evidence grades

| Grade | Meaning | Examples |
|---|---|---|
| **E1** | Official standard, specification, or regulator guidance with a stable identifier | FIPS 203, RFC 8439, NIST IR 8547 |
| **E2** | Peer-reviewed paper in a recognized venue, with a clear result | CRYPTO/EUROCRYPT/USENIX/CCS/IEEE S&P papers |
| **E3** | Technical report, preprint with public review, or maintained specification from a recognized group | IACR ePrint, CFRG drafts, project specifications |
| **E4** | Maintained library or vendor documentation | RustCrypto docs, libsodium docs |
| **E5** | This review's synthesis, engineering judgement, or recommendation | "AegisCrypt should…" |

## Access honesty statement

This review did **not** read every full text. For most entries the standard
citation was sufficient; for a subset the official landing page or abstract was
verified on 2026-12-01. The *Access* column in
[`BIBLIOGRAPHY.md`](BIBLIOGRAPHY.md) records which. Where a claim depends on a
result that could not be verified, the report says so or omits it. No reference in
this review was invented, and no inaccessible full text is summarized as if it had
been read.

## Relationship to production

This review is input to decisions, not a decision. Production choices remain
governed by [`specifications/`](../../specifications/) and
[`docs/adr/`](../../docs/adr/README.md). Recommendations that would change a
guarantee or a format require an ADR and security review.

## What this phase did not do

- It did not design or implement an original cipher.
- It did not benchmark or validate any implementation.
- It did not audit any library.
- It did not claim any algorithm is secure for AegisCrypt's use without the stated
  assumptions.
