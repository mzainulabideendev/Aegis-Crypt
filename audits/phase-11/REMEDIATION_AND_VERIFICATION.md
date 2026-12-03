# Remediation and Independent Verification

- **Status:** Process in force; **no external finding has been remediated or
  independently verified yet**.
- **Related:** [`FINDINGS_REGISTER.md`](FINDINGS_REGISTER.md),
  [`RELEASE_BLOCKERS.md`](RELEASE_BLOCKERS.md),
  [`SIGNOFF.md`](SIGNOFF.md)

> The author of a fix cannot be the sole verifier. A test run by the fix author is
> evidence, not independent verification. A finding is not closed until an
> independent verifier confirms the fix.

## 1. Lifecycle

```
Reported
  → Triaged (severity, scope, duplicate check)
    → Accepted / Rejected / Out of scope (reason recorded)
      → Fix developed + regression test
        → Internal review + full suite
          → Independent verification
            → Resolved, Mitigated, or Risk accepted (with approval)
              → Retest after any related change
```

## 2. Required record fields

Every finding must record:

- stable ID (`AUD-YYYY-NNN` for external, `PRE-11-NNN` for internal preparation);
- source (external reviewer, internal test, fuzzing, user report, dependency
  advisory);
- affected component and commit/version;
- severity (CVSS v3.1 vector plus threat-model adjustment);
- preconditions and threat-model assumptions;
- description, impact, and exploitability;
- evidence (commands, logs, PoC, links);
- remediation and regression test;
- fix commit;
- verifier identity/role, independence statement, date, method, and evidence;
- retest result;
- final state: `Open`, `Fixed`, `Mitigated`, `Risk accepted`, `False positive`,
  `Out of scope`; and
- closure approval.

## 3. Severity and response targets

| Severity | Target acknowledgement | Target fix | Release impact |
|---|---|---|---|
| Critical | 1 business day | 7 days or mitigation | Blocks release; no waiver |
| High | 3 business days | 30 days | Blocks release unless approved mitigation |
| Medium | 7 business days | 90 days | Blocks release unless documented risk acceptance |
| Low | 14 business days | Next release | May ship with record if justified |
| Informational | Best effort | Best effort | No automatic block |

These are targets, not guarantees. The project is volunteer-driven.

## 4. Independent verification method

The verifier must:

1. confirm independence (did not author the code or fix);
2. read the finding, fix diff, and regression test;
3. reproduce the original issue on the pre-fix commit or a faithful model;
4. run the regression test and relevant full suite on the fixed commit;
5. attempt a bypass or variant where applicable;
6. record exact commands, toolchain, and output; and
7. state one of:
   - `Verified fixed`;
   - `Partially fixed — residual issue`;
   - `Fix not effective`;
   - `Cannot verify — insufficient evidence`.

A `Verified fixed` statement must name the verifier and date. A maintainer cannot
substitute an author's self-check for this step.

## 5. Regression and retest

- Every accepted finding gets a regression test that fails before the fix and
  passes after.
- Security-relevant fixes require a full workspace test run and the Phase 10
  security suite.
- Findings affecting the same primitive or parser trigger a targeted review of
  adjacent paths.
- A later change that touches the fix requires a retest entry.

## 6. Risk acceptance

A release blocker can be waived only by a written, signed risk acceptance that:

- identifies the finding and release;
- explains why exploitation is not feasible or why impact is acceptable;
- states the residual risk and compensating controls;
- has an expiry date and owner; and
- is approved by the release sign-off roles in [`SIGNOFF.md`](SIGNOFF.md).

Critical findings cannot be risk-accepted for a production release. High findings
cannot be risk-accepted without an independent reviewer's concurrence.

## 7. Evidence retention

Keep:

- the original report and attachments;
- fix commits and diffs;
- regression tests and logs;
- verifier statements;
- retest results; and
- release-blocker and sign-off records.

Do not rewrite history to hide a security fix. Do not delete crash artifacts or PoCs
that are needed for retest.
