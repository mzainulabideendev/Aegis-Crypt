"""AegisCrypt Phase 0 repository checks.

These checks are intentionally dependency-free (Python standard library only) so
they run identically on developer machines and in CI.

Checks:
  1. Required Phase 0 documents exist.
  2. Relative Markdown links resolve to files that exist.
  3. No absolute security claims ("unbreakable", "military-grade", ...) appear
     outside a negated context.
  4. Every ADR file is listed in the ADR index.
  5. No production crate depends on the research tree.

Exit code is non-zero if any check fails.
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]

REQUIRED_FILES = [
    "README.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "LICENSE",
    "LICENSE-MIT",
    "LICENSE-APACHE",
    "docs/LICENSE_DECISION.md",
    "specifications/THREAT_MODEL.md",
    "specifications/SECURITY_OBJECTIVES.md",
    "specifications/PRODUCTION_VS_EXPERIMENTAL.md",
    "specifications/CRYPTOGRAPHIC_ARCHITECTURE.md",
    "specifications/FILE_FORMAT_REQUIREMENTS.md",
    "research/RESEARCH_CHARTER.md",
    "research/RESEARCH_QUESTIONS.md",
    "research/README.md",
    "research/literature_review/README.md",
    "research/literature_review/REPORT.md",
    "research/literature_review/BIBLIOGRAPHY.md",
    "research/literature_review/COMPARISON_MATRIX.md",
    "research/literature_review/OPEN_QUESTIONS.md",
    "research/literature_review/RECOMMENDATIONS.md",
    "research/mathematics/README.md",
    "research/lattice/README.md",
    "research/code_based/README.md",
    "research/hash_based/README.md",
    "research/nonlinear/README.md",
    "research/hybrid/README.md",
    "research/security_proofs/README.md",
    "research/attack_analysis/README.md",
    "research/original/README.md",
    "research/original/METHOD.md",
    "research/original/PRIOR_ART.md",
    "research/original/AC-LATTICE.md",
    "research/original/AC-CODE.md",
    "research/original/AC-NONLINEAR.md",
    "research/original/AC-HASH.md",
    "research/original/AC-HYBRID.md",
    "research/original/REVIEW.md",
    "research/original/UNCERTAINTIES.md",
    "research/prototypes/README.md",
    "research/prototypes/CANDIDATE_EVALUATION_MATRIX.md",
    "research/prototypes/EVALUATION_PROTOCOL.md",
    "research/prototypes/NEGATIVE_RESULTS.md",
    "docs/PHASE_3_PROTOTYPE_REPORT.md",
    "docs/adr/ADR-0009-phase-2-research-rejections.md",
    "docs/adr/ADR-0010-primitive-backends.md",
    "docs/adr/ADR-0011-phase-3-prototype-gate.md",
    "docs/PHASE_2B_REPORT.md",
    "fuzz/README.md",
    "docs/ROADMAP.md",
    "docs/DEPENDENCY_POLICY.md",
    "docs/SECURE_DEVELOPMENT_POLICY.md",
    "docs/adr/README.md",
    "deny.toml",
    "docs/PHASE_11_AUDIT_PREPARATION_REPORT.md",
    "audits/phase-11/README.md",
    "audits/phase-11/AUDIT_SCOPE.md",
    "audits/phase-11/ENGAGEMENT_PACKAGE.md",
    "audits/phase-11/REVIEW_REQUEST.md",
    "audits/phase-11/REQUEST_LOG.md",
    "audits/phase-11/CRYPTOGRAPHIC_SPECIFICATION_PACKAGE.md",
    "audits/phase-11/PROTOCOL_DOCUMENTATION.md",
    "audits/phase-11/SECURITY_ASSUMPTIONS.md",
    "audits/phase-11/KEY_MANAGEMENT_DOCUMENTATION.md",
    "audits/phase-11/FILE_FORMAT_SPECIFICATION.md",
    "audits/phase-11/TEST_VECTORS.md",
    "audits/phase-11/REPRODUCIBLE_BUILDS.md",
    "audits/phase-11/DEPENDENCY_INVENTORY.md",
    "audits/phase-11/SBOM.md",
    "audits/phase-11/sbom/aegis.cdx.json",
    "audits/phase-11/FUZZING_RESULTS.md",
    "audits/phase-11/VULNERABILITY_HISTORY.md",
    "audits/phase-11/KNOWN_LIMITATIONS.md",
    "audits/phase-11/FINDINGS_REGISTER.md",
    "audits/phase-11/REMEDIATION_AND_VERIFICATION.md",
    "audits/phase-11/RELEASE_BLOCKERS.md",
    "audits/phase-11/SIGNOFF.md",
    "specifications/SPECIFICATION_STATUS.md",
    "specifications/PRODUCTION_PROVIDER_POLICY.md",
    "release/README.md",
    "release/RELEASE_GATES.md",
    "release/SUPPORTED_PLATFORMS.md",
    "release/VERIFICATION.md",
    "release/ROLLOUT_AND_ROLLBACK.md",
    "release/EVIDENCE.json",
    "scripts/release/check_release_readiness.py",
    "docs/PHASE_12_RELEASE_READINESS_REPORT.md",
    "docs/SUPPORT_MATRIX.md",
    "docs/LIMITATIONS.md",
    "docs/INSTALLATION.md",
    "docs/USER_GUIDE.md",
    "docs/CLI_REFERENCE.md",
    "docs/MIGRATION.md",
    "CHANGELOG.md",
    "VERSION",
]

# Phrases that must never appear as an unqualified claim.
BANNED_PHRASES = [
    "unbreakable",
    "unhackable",
    "military-grade",
    "100% secure",
    "guaranteed secure",
    "impossible to crack",
]

# Words that turn a banned phrase into a statement *about* the phrase rather than
# a claim of it. Lines containing any of these are allowed.
NEGATIONS = [
    "not",
    "no ",
    "never",
    "cannot",
    "can't",
    "nor",
    "without",
    "avoid",
    "prohibit",
    "forbid",
    "forbidden",
    "refuse",
    "no-such",
]

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
FENCE_RE = re.compile(r"```.*?```", re.DOTALL)


def strip_code_fences(text: str) -> str:
    return FENCE_RE.sub("", text)


def is_negated(line: str) -> bool:
    lowered = line.lower()
    return any(token in lowered for token in NEGATIONS)


def check_required(errors: list[str]) -> None:
    for rel in REQUIRED_FILES:
        if not (ROOT / rel).is_file():
            errors.append(f"missing required file: {rel}")


def check_links(errors: list[str]) -> None:
    for md in ROOT.rglob("*.md"):
        if any(part in {".git", "target"} for part in md.parts):
            continue
        if "github push code" in md.parts:
            continue
        text = strip_code_fences(md.read_text(encoding="utf-8", errors="replace"))
        for raw in LINK_RE.findall(text):
            target = raw.strip().strip("<>")
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target = target.split("#", 1)[0].split("?", 1)[0]
            if not target:
                continue
            resolved = (md.parent / target).resolve()
            if not resolved.exists():
                rel = md.relative_to(ROOT).as_posix()
                errors.append(f"broken link in {rel}: {raw}")


def check_claims(errors: list[str]) -> None:
    for md in ROOT.rglob("*.md"):
        if any(part in {".git", "target"} for part in md.parts):
            continue
        if "github push code" in md.parts:
            continue
        rel = md.relative_to(ROOT).as_posix()
        for lineno, line in enumerate(
            md.read_text(encoding="utf-8", errors="replace").splitlines(), start=1
        ):
            lowered = line.lower()
            for phrase in BANNED_PHRASES:
                if phrase in lowered and not is_negated(line):
                    errors.append(
                        f"absolute security claim in {rel}:{lineno}: {phrase!r}"
                    )


def check_adr_index(errors: list[str]) -> None:
    index = ROOT / "docs" / "adr" / "README.md"
    if not index.is_file():
        return
    index_text = index.read_text(encoding="utf-8", errors="replace")
    for adr in sorted((ROOT / "docs" / "adr").glob("ADR-*.md")):
        if adr.name not in index_text:
            errors.append(f"ADR not listed in docs/adr/README.md: {adr.name}")


def check_research_isolation(errors: list[str]) -> None:
    for manifest in (ROOT / "crates").rglob("Cargo.toml"):
        text = manifest.read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if "research" in stripped and "path" in stripped:
                rel = manifest.relative_to(ROOT).as_posix()
                errors.append(f"production crate depends on research: {rel}: {stripped}")


def check_research_banners(errors: list[str]) -> None:
    """Research documents that make claims must open with an experimental banner."""
    for directory in ("original", "prototypes"):
        for md in sorted((ROOT / "research" / directory).glob("*.md")):
            head = md.read_text(encoding="utf-8", errors="replace")[:800]
            if "EXPERIMENTAL" not in head:
                rel = md.relative_to(ROOT).as_posix()
                errors.append(f"missing experimental banner: {rel}")


def main() -> int:
    errors: list[str] = []

    check_required(errors)
    check_links(errors)
    check_claims(errors)
    check_adr_index(errors)
    check_research_isolation(errors)
    check_research_banners(errors)

    if errors:
        print("Repository checks FAILED:")
        for err in errors:
            print(f"  - {err}")
        return 1

    print("Repository checks passed:")
    print(f"  - {len(REQUIRED_FILES)} required files present")
    print("  - all relative Markdown links resolve")
    print("  - no unqualified absolute security claims")
    print("  - all ADRs indexed")
    print("  - no production crate depends on research/")
    print("  - all original-research and prototype documents carry the experimental banner")
    return 0


if __name__ == "__main__":
    sys.exit(main())
