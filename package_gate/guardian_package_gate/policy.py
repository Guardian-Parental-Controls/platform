"""Package-gate policy decisions, mirroring server/src/workspaces/packages.py."""

from __future__ import annotations

from .models import (
    Decision,
    MaliciousFinding,
    Remediation,
    ScanReport,
    VulnerabilityFinding,
)


def remediation_for_vulnerabilities(
    name: str,
    version: str,
    vulnerabilities: tuple[VulnerabilityFinding, ...] | list[VulnerabilityFinding],
) -> Remediation | None:
    if not vulnerabilities:
        return None
    all_fixed = sorted(
        {
            fixed
            for finding in vulnerabilities
            for fixed in finding.fixed_versions
            if fixed and fixed != version
        }
    )
    if all_fixed:
        message = (
            f'Version {version} of {name} has known vulnerabilities. '
            f'The package was not changed automatically. Fixed versions reported by the scan: {", ".join(all_fixed)}. '
            'Choose a version to fetch through the package gate.'
        )
    else:
        message = (
            f'Version {version} of {name} has known vulnerabilities. '
            'No fixed version was reported by this scan; the package was not changed automatically.'
        )
    return Remediation(
        action="upgrade_available" if all_fixed else "no_fix_reported",
        current_version=version,
        suggested_versions=tuple(all_fixed),
        items=tuple(finding.to_dict() for finding in vulnerabilities),
        message=message,
        automatic_substitution=False,
    )


def decide_from_report(
    *,
    report: ScanReport,
    name: str,
    version: str,
    artifact_digest: str | None,
    signature_verified: bool,
    source_verified: bool,
    allow_unscanned: bool,
    prior_cached: Decision | None = None,
) -> Decision:
    """Apply the plan's package decisions. Never silent-substitutes a version."""

    malicious = report.malicious_findings
    vulnerabilities = report.vulnerabilities

    if malicious:
        ids = ", ".join(finding.id for finding in malicious[:5])
        return Decision(
            verdict="blocked",
            reason_code="malicious_package",
            explanation=(
                f'{name} {version} matches known malicious package records ({ids}). '
                'It was blocked in this workspace. This is not a policy choice a parent can override; '
                'use the separate Security Lab profile for deliberate practice targets.'
            ),
        )

    if not artifact_digest:
        return Decision(
            verdict="held",
            reason_code="missing_artifact_digest",
            explanation=(
                'The download did not include an artifact digest, so its integrity could not be '
                'tied to a scan result. New downloads are held until the gate can verify them.'
            ),
        )
    if not signature_verified:
        return Decision(
            verdict="held",
            reason_code="signature_not_verified",
            explanation=(
                'The package hash or integrity evidence could not be verified. New downloads are '
                'held until verification succeeds.'
            ),
        )

    if report.status != "completed":
        if prior_cached is not None:
            if prior_cached.verdict == "allowed_with_warning":
                explanation = (
                    f'The scanner reported "{report.status}", so this download uses the cached checked artifact for '
                    f'{name} {version}. The earlier scan recorded known vulnerabilities; those warnings still apply. '
                    'Cached checked artifacts remain usable.'
                )
                return Decision(
                    verdict="allowed_with_warning",
                    reason_code="cached_prior_scan",
                    explanation=explanation,
                    remediation=prior_cached.remediation,
                )
            if prior_cached.verdict == "allowed":
                return Decision(
                    verdict="allowed",
                    reason_code="cached_prior_scan",
                    explanation=(
                        f'The scanner reported "{report.status}", so this download uses the cached checked artifact for '
                        f'{name} {version}. Cached checked artifacts remain usable while new scans are held.'
                    ),
                )
            if prior_cached.verdict == "unscanned":
                if allow_unscanned:
                    return Decision(
                        verdict="unscanned",
                        reason_code="cached_prior_scan",
                        explanation=(
                            f'The scanner reported "{report.status}", so this download uses the cached artifact for '
                            f'{name} {version}. That earlier artifact was never scanned and remains labelled unscanned.'
                        ),
                    )
                return Decision(
                    verdict="blocked",
                    reason_code="unscanned_blocked",
                    explanation=(
                        'This download was not scanned and the workspace policy blocks unscanned downloads.'
                    ),
                )
        if report.status == "not_scanned":
            if allow_unscanned:
                return Decision(
                    verdict="unscanned",
                    reason_code="unscanned_allowed",
                    explanation=(
                        'This download was not scanned. It is marked unscanned and can run only inside '
                        'the workspace; scanning detects known issues and this item has no completed scan.'
                    ),
                )
            return Decision(
                verdict="blocked",
                reason_code="unscanned_blocked",
                explanation='This download was not scanned and the workspace policy blocks unscanned downloads.',
            )
        reason = "scan_failed" if report.status == "failed" else "scan_pending"
        return Decision(
            verdict="held",
            reason_code=reason,
            explanation=(
                f'The package scan is {report.status}. New artifacts are held while scanning is incomplete; '
                'already cached checked artifacts can still be used. Nothing was installed or substituted.'
            ),
        )

    if not source_verified:
        if allow_unscanned:
            return Decision(
                verdict="unscanned",
                reason_code="unverified_source",
                explanation=(
                    'This download came from a source the gate could not verify. It is labelled '
                    'unscanned and runs only inside the workspace.'
                ),
            )
        return Decision(
            verdict="blocked",
            reason_code="unverified_source_blocked",
            explanation=(
                'This download came from an unverified source and the workspace policy blocks unscanned downloads.'
            ),
        )

    if vulnerabilities:
        remediation = remediation_for_vulnerabilities(name, version, vulnerabilities)
        ids = ", ".join(
            f'{item.id} ({item.severity})' for item in vulnerabilities[:6]
        )
        return Decision(
            verdict="allowed_with_warning",
            reason_code="known_vulnerabilities",
            explanation=(
                f'{name} {version} has known vulnerability records: {ids}. '
                f'{remediation.message} The requested version was not changed silently. '
                'The package may run only inside the isolated workspace.'
            ),
            remediation=remediation,
        )

    return Decision(
        verdict="allowed",
        reason_code="no_known_issues",
        explanation=(
            f'The package gate scanned and verified {name} {version} and found no known malware or vulnerability records. '
            'Scanning finds known issues only; this is not a guarantee that the package is free of problems. '
            'Containment comes from the workspace isolation boundary.'
        ),
    )


def decide_unscanned(*, name: str, version: str, source: str, allow_unscanned: bool) -> Decision:
    """Policy for direct URL/Git/archive installs reported outside the registry path."""

    if allow_unscanned:
        return Decision(
            verdict="unscanned",
            reason_code="unscanned_allowed",
            explanation=(
                f'{name} {version} from {source} was not fetched through a supported registry mirror. '
                'It is marked unscanned and is not counted as checked; it may run only inside the workspace.'
            ),
        )
    return Decision(
        verdict="blocked",
        reason_code="unscanned_blocked",
        explanation=(
            f'{name} {version} from {source} was not scanned and the workspace policy blocks unscanned downloads.'
        ),
    )
