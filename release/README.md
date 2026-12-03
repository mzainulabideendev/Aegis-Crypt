# Controlled release operations

**Current decision: blocked.** This directory defines release process and
verification. It does not publish binaries, enable a production provider, or
authorize a release. The source repository is public; no production package or
signed release artifact has been issued.

## Documents

- [Release gates](RELEASE_GATES.md) — mandatory criteria and current status.
- [Supported platforms](SUPPORTED_PLATFORMS.md) — validated support versus build
  targets.
- [Release verification](VERIFICATION.md) — checksums, signatures, provenance,
  and source-build procedure.
- [Staged rollout and rollback](ROLLOUT_AND_ROLLBACK.md) — RC, approval,
  monitoring, containment, and recovery.
- [Evidence record](EVIDENCE.json) — machine-readable current gate state.

The release gate helper is
[`scripts/release/check_release_readiness.py`](../scripts/release/check_release_readiness.py).
It exits non-zero while a required item is incomplete. It checks completeness of
the evidence record only; it cannot authenticate a reviewer, audit report,
signature, or risk acceptance.
