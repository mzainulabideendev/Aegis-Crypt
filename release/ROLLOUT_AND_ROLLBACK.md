# Staged rollout and rollback

This is the required procedure for a future approved release; it is not
authorization to publish the current version.

## Rollout

1. Freeze a commit and signed tag only after every hard gate and sign-off is
   complete.
2. Publish a release candidate to a controlled evaluation group. State the
   exact supported platforms, algorithms, file-format versions, known issues,
   and whether test data only is permitted.
3. Keep the candidate opt-in. Do not silently update users or write a new
   format from an older client.
4. Observe for the release interval approved in the signed record. Triage
   crashes, authentication failures, corruption reports, platform failures,
   and vulnerability reports.
5. Expand rollout only with release-manager and security-maintainer approval.
6. Promote a separately signed GA tag only when GA-specific gates pass.

## Rollback and incident response

- Stop new distribution and package publication; revoke/disable download links
  where possible. Do not delete release records, signatures, or evidence.
- Publish a concise advisory through the private vulnerability process first
  where disclosure timing permits; notify affected users with actionable
  mitigations.
- Never overwrite or silently replace a signed artifact or tag. Mark the
  affected version withdrawn and issue a new version with explicit migration
  and compatibility behavior.
- Do not automatically delete, rewrite, or decrypt user files during rollback.
  Preserve originals and backups. If format compatibility is affected, provide
  a separately reviewed read-only recovery tool and communicate its constraints.
- Revoke signing credentials if compromise is suspected, rotate through an
  independently verified process, and identify the last trusted artifact.
- Record timeline, impact, artifact hashes, affected versions, mitigations,
  root cause, and post-incident actions without collecting user secrets.

Rollback of a release is distribution containment; it cannot recall files
already encrypted or repair data loss. Users must retain independent backups.
