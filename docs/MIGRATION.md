# Migration and compatibility

No supported production version or stable file-format specification exists.
The current file format v1 is a draft and has not passed independent review.
Do not treat the `1.0.0-rc.1` source version as a stable release.

## Development drafts

- The earlier `0.1.0` version denotes unreleased development source.
- The workspace's current `1.0.0-rc.1` version is a local release-candidate
  preparation state only; it has not been tagged or published.
- The source API/ABI and file-format version are independently versioned. A
  crate version change does not make the file format stable.
- No automatic upgrade, in-place conversion, downgrade, or recovery guarantee
  is provided. Preserve the original file and a separate backup before any
  disposable test migration.

If a reviewed stable format is approved later, release notes must publish a
format-specific migration path, supported old-reader window, downgrade policy,
recovery behavior, and cross-version interoperability results before users are
asked to migrate.
