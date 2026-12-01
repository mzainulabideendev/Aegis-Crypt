# ADR-0004: Versioned algorithm identifiers and formats

- **Status:** Accepted
- **Date:** 2026-12-01
- **Deciders:** AegisCrypt maintainers
- **Supersedes:** none
- **Superseded by:** none

## Context

Encrypted containers outlive the software that created them. Algorithms age,
parameters change, and implementations get replaced. If a format silently changes
behavior or accepts weaker algorithms, old data may become unreadable or, worse,
downgraded without detection. AegisCrypt needs a stable, explicit versioning
scheme from the start.

## Decision

1. Every container carries a magic value, a format version (major.minor), and
   explicit, stable algorithm identifiers.
2. `FormatVersion` uses a 16-bit major and 16-bit minor, big-endian on the wire.
   Major `0` is reserved and invalid for released data.
3. Algorithm identifiers use canonical uppercase strings (for example
   `AES-256-GCM`, `ML-KEM-768`) and are immutable once published.
4. A reader MUST reject unknown algorithms and formats rather than guessing.
5. Minor format versions may add optional, authenticated fields. Major versions
   may break compatibility and require an explicit migration path.
6. The algorithm registry contains **production identifiers only**; experimental
   constructions never appear in it.
7. Parameter changes that affect security are treated as new identifiers or new
   format versions, not silent defaults.

## Consequences

### Positive

- Long-term decryptability and predictable compatibility.
- Downgrade and confusion attacks become detectable.
- Multiple implementations can interoperate against a stable contract.

### Negative

- Older readers cannot open newer data; tooling must handle version errors well.
- Every format change requires documentation and test vectors.

### Follow-up work

- Assign numeric wire tags for algorithms in the v1 format specification.
- Add downgrade and unknown-version tests.
- Publish test vectors for each version.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Versionless format | Silent breakage; impossible to evolve safely |
| Algorithm inferred from key size | Ambiguous and downgrade-prone |
| Opportunistic fallback to older algorithms | Hides failures; enables downgrade attacks |

## References

- `crates/aegis-core/src/identifiers.rs`
- `specifications/FILE_FORMAT_REQUIREMENTS.md`
