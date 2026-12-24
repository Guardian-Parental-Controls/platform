"""Deterministic package-gate policy for Guardian Workspaces.

The workspace supervisor performs downloads and scanning inside the package
gate lane and submits structured reports here. This module is the single
policy decision point. It never installs, deletes or silently substitutes a
package version. Parents are not asked to adjudicate package findings.
"""

from __future__ import annotations

from src.models.core import db
from src.models.workspace import (
    WorkspacePackageDecision,
    WorkspacePackageInventory,
    WorkspacePolicyVersion,
)
from src.workspaces.audit import append_platform_event
from src.workspaces.errors import (
    WorkspaceConflict,
    WorkspaceValidationError,
)
from src.workspaces.policy import default_policy
from src.workspaces.security import ensure_utc, isoformat_z, utc_now

ECOSYSTEMS = ('npm', 'pypi', 'apt')
SCAN_STATUSES = ('completed', 'failed', 'pending', 'not_scanned')
RUNNABLE_VERDICTS = ('allowed', 'allowed_with_warning', 'unscanned')
_INVENTORY_STATUS = {
    'allowed': 'checked',
    'allowed_with_warning': 'vulnerable',
    'unscanned': 'unscanned',
}
_ALLOWED_FIELDS = {
    'request_id',
    'ecosystem',
    'name',
    'version',
    'source',
    'source_verified',
    'artifact_digest',
    'scan_status',
    'cached',
    'signature_verified',
    'malicious_findings',
    'vulnerabilities',
    'is_rescan',
    'scan_engine',
}


def _text(value, field, *, max_length, required=True):
    if value is None:
        if required:
            raise WorkspaceValidationError(f'{field} is required.', code='invalid_package_report')
        return None
    if not isinstance(value, str):
        raise WorkspaceValidationError(f'{field} must be text.', code='invalid_package_report')
    value = value.strip()
    if required and not value:
        raise WorkspaceValidationError(f'{field} is required.', code='invalid_package_report')
    if len(value) > max_length:
        raise WorkspaceValidationError(
            f'{field} must be at most {max_length} characters.',
            code='invalid_package_report',
        )
    return value or None


def _boolean(value, field, default):
    if value is None:
        return default
    if not isinstance(value, bool):
        raise WorkspaceValidationError(f'{field} must be true or false.', code='invalid_package_report')
    return value


def _normalize_findings(raw, field, *, with_fixed_versions=False):
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > 100:
        raise WorkspaceValidationError(f'{field} must be a list of at most 100 items.', code='invalid_package_report')
    normalized = []
    for index, item in enumerate(raw):
        prefix = f'{field}[{index}]'
        if isinstance(item, str):
            item = {'summary': item}
        if not isinstance(item, dict):
            raise WorkspaceValidationError(f'{prefix} must be an object.', code='invalid_package_report')
        allowed = {'id', 'summary', 'severity', 'fixed_versions', 'title'} if with_fixed_versions else {'id', 'summary', 'title'}
        extra = set(item) - allowed
        if extra:
            raise WorkspaceValidationError(
                f'{prefix} contains unsupported fields: {", ".join(sorted(extra))}.',
                code='invalid_package_report',
            )
        summary = _text(
            item.get('summary') or item.get('title'),
            f'{prefix}.summary',
            max_length=500,
        )
        entry = {
            'id': _text(item.get('id'), f'{prefix}.id', max_length=100, required=False) or f'finding-{index + 1}',
            'summary': summary,
        }
        if with_fixed_versions:
            severity = _text(item.get('severity'), f'{prefix}.severity', max_length=20, required=False) or 'unknown'
            fixed = item.get('fixed_versions') or []
            if not isinstance(fixed, list) or any(not isinstance(version, str) or not version.strip() for version in fixed):
                raise WorkspaceValidationError(
                    f'{prefix}.fixed_versions must be a list of version strings.',
                    code='invalid_package_report',
                )
            if len(fixed) > 50 or any(len(version) > 80 for version in fixed):
                raise WorkspaceValidationError(f'{prefix}.fixed_versions is too large.', code='invalid_package_report')
            entry['severity'] = severity
            entry['fixed_versions'] = sorted({version.strip() for version in fixed})
        normalized.append(entry)
    return normalized


def _normalize_report(payload):
    if not isinstance(payload, dict):
        raise WorkspaceValidationError('Package report must be an object.', code='invalid_package_report')
    extra = set(payload) - _ALLOWED_FIELDS
    if extra:
        raise WorkspaceValidationError(
            f'Package report contains unsupported fields: {", ".join(sorted(extra))}.',
            code='invalid_package_report',
        )
    report = {
        'request_id': _text(payload.get('request_id'), 'request_id', max_length=80),
        'ecosystem': _text(payload.get('ecosystem'), 'ecosystem', max_length=16).lower(),
        'name': _text(payload.get('name'), 'name', max_length=160),
        'version': _text(payload.get('version'), 'version', max_length=80),
        'source': _text(payload.get('source'), 'source', max_length=200, required=False),
        'source_verified': _boolean(payload.get('source_verified'), 'source_verified', False),
        'artifact_digest': _text(payload.get('artifact_digest'), 'artifact_digest', max_length=80, required=False),
        'scan_status': _text(payload.get('scan_status'), 'scan_status', max_length=20).lower(),
        'cached': _boolean(payload.get('cached'), 'cached', False),
        'signature_verified': _boolean(payload.get('signature_verified'), 'signature_verified', False),
        'malicious_findings': _normalize_findings(payload.get('malicious_findings'), 'malicious_findings'),
        'vulnerabilities': _normalize_findings(payload.get('vulnerabilities'), 'vulnerabilities', with_fixed_versions=True),
        'is_rescan': _boolean(payload.get('is_rescan'), 'is_rescan', False),
        'scan_engine': _text(payload.get('scan_engine'), 'scan_engine', max_length=80, required=False),
    }
    if report['ecosystem'] not in ECOSYSTEMS:
        raise WorkspaceValidationError(
            f'Unsupported ecosystem. Expected one of: {", ".join(ECOSYSTEMS)}.',
            code='invalid_package_report',
        )
    if report['scan_status'] not in SCAN_STATUSES:
        raise WorkspaceValidationError(
            f'scan_status must be one of: {", ".join(SCAN_STATUSES)}.',
            code='invalid_package_report',
        )
    return report


def _current_policy(workspace):
    version = (
        WorkspacePolicyVersion.query.filter_by(workspace_id=workspace.id)
        .order_by(WorkspacePolicyVersion.version.desc())
        .first()
    )
    if version is None:
        return default_policy(), None
    settings = version.settings_json if isinstance(version.settings_json, dict) else default_policy()
    return settings, version.version


def _remediation_for_vulnerabilities(report):
    if not report['vulnerabilities']:
        return None
    all_fixed = sorted({
        version
        for finding in report['vulnerabilities']
        for version in finding.get('fixed_versions', [])
        if version != report['version']
    })
    if all_fixed:
        message = (
            f'Version {report["version"]} of {report["name"]} has known vulnerabilities. '
            f'The package was not changed automatically. Fixed versions reported by the scan: {", ".join(all_fixed)}. '
            'Choose a version to fetch through the package gate.'
        )
    else:
        message = (
            f'Version {report["version"]} of {report["name"]} has known vulnerabilities. '
            'No fixed version was reported by this scan; the package was not changed automatically.'
        )
    return {
        'action': 'upgrade_available' if all_fixed else 'no_fix_reported',
        'current_version': report['version'],
        'suggested_versions': all_fixed,
        'items': report['vulnerabilities'],
        'automatic_substitution': False,
        'message': message,
    }


def _cached_prior_inventory(workspace, report):
    if not report['cached'] or not report['artifact_digest']:
        return None
    inventory = WorkspacePackageInventory.query.filter_by(
        workspace_id=workspace.id,
        ecosystem=report['ecosystem'],
        name=report['name'],
    ).first()
    if inventory is None:
        return None
    if inventory.version != report['version']:
        return None
    if inventory.artifact_digest != report['artifact_digest']:
        return None
    if inventory.status not in {'checked', 'vulnerable', 'unscanned'}:
        return None
    if inventory.last_decision_id is None:
        return None
    prior = db.session.get(WorkspacePackageDecision, inventory.last_decision_id)
    if prior is None or prior.verdict not in RUNNABLE_VERDICTS:
        return None
    return prior


def _decide(workspace, report, policy, policy_version, prior_cached):
    allow_unscanned = bool((policy.get('packages') or {}).get('allow_unscanned', True))
    malicious = report['malicious_findings']
    vulnerabilities = report['vulnerabilities']

    if malicious:
        ids = ', '.join(finding['id'] for finding in malicious[:5])
        return {
            'verdict': 'blocked',
            'reason_code': 'malicious_package',
            'explanation': (
                f'{report["name"]} {report["version"]} matches known malicious package records ({ids}). '
                'It was blocked in this workspace. This is not a policy choice a parent can override; '
                'use the separate Security Lab profile for deliberate practice targets.'
            ),
            'remediation': None,
        }

    if not report['artifact_digest']:
        return {
            'verdict': 'held',
            'reason_code': 'missing_artifact_digest',
            'explanation': 'The download did not include an artifact digest, so its integrity could not be tied to a scan result. New downloads are held until the gate can verify them.',
            'remediation': None,
        }
    if not report['signature_verified']:
        return {
            'verdict': 'held',
            'reason_code': 'signature_not_verified',
            'explanation': 'The package signature or integrity evidence could not be verified. New downloads are held until verification succeeds.',
            'remediation': None,
        }

    if report['scan_status'] != 'completed':
        if prior_cached is not None:
            inherited_verdict = prior_cached.verdict
            inherited_reason = 'cached_prior_scan'
            if inherited_verdict == 'allowed_with_warning':
                explanation = (
                    f'The scanner reported "{report["scan_status"]}", so this download uses the cached checked artifact for '
                    f'{report["name"]} {report["version"]}. The earlier scan recorded known vulnerabilities; those warnings still apply. '
                    'Cached checked artifacts remain usable.'
                )
                remediation = prior_cached.remediation_json
            elif inherited_verdict == 'unscanned':
                explanation = (
                    f'The scanner reported "{report["scan_status"]}", so this download uses the cached artifact for '
                    f'{report["name"]} {report["version"]}. That earlier artifact was never scanned and remains labelled unscanned.'
                )
                remediation = None
            else:
                explanation = (
                    f'The scanner reported "{report["scan_status"]}", so this download uses the cached checked artifact for '
                    f'{report["name"]} {report["version"]}. Cached checked artifacts remain usable while new scans are held.'
                )
                remediation = None
            return {
                'verdict': inherited_verdict,
                'reason_code': inherited_reason,
                'explanation': explanation,
                'remediation': remediation,
            }
        if report['scan_status'] == 'not_scanned':
            if allow_unscanned:
                return {
                    'verdict': 'unscanned',
                    'reason_code': 'unscanned_allowed',
                    'explanation': 'This download was not scanned. It is marked unscanned and can run only inside the workspace; scanning detects known issues and this item has no completed scan.',
                    'remediation': None,
                }
            return {
                'verdict': 'blocked',
                'reason_code': 'unscanned_blocked',
                'explanation': 'This download was not scanned and the workspace policy blocks unscanned downloads.',
                'remediation': None,
            }
        reason = 'scan_failed' if report['scan_status'] == 'failed' else 'scan_pending'
        return {
            'verdict': 'held',
            'reason_code': reason,
            'explanation': (
                f'The package scan is {report["scan_status"]}. New artifacts are held while scanning is incomplete; '
                'already cached checked artifacts can still be used. Nothing was installed or substituted.'
            ),
            'remediation': None,
        }

    if not report['source_verified']:
        if allow_unscanned:
            return {
                'verdict': 'unscanned',
                'reason_code': 'unverified_source',
                'explanation': 'This download came from a source the gate could not verify. It is labelled unscanned and runs only inside the workspace.',
                'remediation': None,
            }
        return {
            'verdict': 'blocked',
            'reason_code': 'unverified_source_blocked',
            'explanation': 'This download came from an unverified source and the workspace policy blocks unscanned downloads.',
            'remediation': None,
        }

    if vulnerabilities:
        remediation = _remediation_for_vulnerabilities(report)
        ids = ', '.join(f'{item["id"]} ({item.get("severity", "unknown")})' for item in vulnerabilities[:6])
        return {
            'verdict': 'allowed_with_warning',
            'reason_code': 'known_vulnerabilities',
            'explanation': (
                f'{report["name"]} {report["version"]} has known vulnerability records: {ids}. '
                f'{remediation["message"]} The requested version was not changed silently. '
                'The package may run only inside the isolated workspace.'
            ),
            'remediation': remediation,
        }

    return {
        'verdict': 'allowed',
        'reason_code': 'no_known_issues',
        'explanation': (
            f'The package gate scanned and verified {report["name"]} {report["version"]} and found no known malware or vulnerability records. '
            'Scanning finds known issues only; this is not a guarantee that the package is free of problems. '
            'Containment comes from the workspace isolation boundary.'
        ),
        'remediation': None,
    }


def serialize_decision(decision):
    return {
        'id': decision.id,
        'request_id': decision.request_id,
        'ecosystem': decision.ecosystem,
        'name': decision.name,
        'version': decision.version,
        'source': decision.source,
        'source_verified': bool(decision.source_verified),
        'artifact_digest': decision.artifact_digest,
        'scan_status': decision.scan_status,
        'cached': bool(decision.cached),
        'verdict': decision.verdict,
        'reason_code': decision.reason_code,
        'explanation': decision.explanation,
        'findings': decision.findings_json or [],
        'remediation': decision.remediation_json,
        'policy_version': decision.policy_version,
        'created_at': isoformat_z(decision.created_at),
    }


def serialize_inventory(item):
    return {
        'id': item.id,
        'ecosystem': item.ecosystem,
        'name': item.name,
        'version': item.version,
        'artifact_digest': item.artifact_digest,
        'status': item.status,
        'last_decision_id': item.last_decision_id,
        'installed_at': isoformat_z(item.installed_at),
        'updated_at': isoformat_z(item.updated_at),
    }


def evaluate_package_report(workspace, payload, *, policy=None):
    report = _normalize_report(payload)
    existing = WorkspacePackageDecision.query.filter_by(
        workspace_id=workspace.id,
        request_id=report['request_id'],
    ).first()
    if existing is not None:
        return {'duplicate': True, 'decision': serialize_decision(existing)}

    if policy is None:
        policy, policy_version = _current_policy(workspace)
    else:
        _, policy_version = _current_policy(workspace)

    prior_cached = _cached_prior_inventory(workspace, report)
    result = _decide(workspace, report, policy, policy_version, prior_cached)

    findings = {
        'malicious': report['malicious_findings'],
        'vulnerabilities': report['vulnerabilities'],
        'scan_status': report['scan_status'],
        'scan_engine': report['scan_engine'],
        'signature_verified': report['signature_verified'],
        'source_verified': report['source_verified'],
        'is_rescan': report['is_rescan'],
    }
    if prior_cached is not None:
        findings['cached_prior_decision_id'] = prior_cached.id

    decision = WorkspacePackageDecision(
        workspace_id=workspace.id,
        request_id=report['request_id'],
        ecosystem=report['ecosystem'],
        name=report['name'],
        version=report['version'],
        source=report['source'],
        source_verified=report['source_verified'],
        artifact_digest=report['artifact_digest'],
        scan_status=report['scan_status'],
        cached=report['cached'],
        verdict=result['verdict'],
        reason_code=result['reason_code'],
        explanation=result['explanation'],
        findings_json=findings,
        remediation_json=result['remediation'],
        policy_version=policy_version,
        created_at=utc_now(),
    )
    db.session.add(decision)
    db.session.flush()

    now = utc_now()
    inventory = WorkspacePackageInventory.query.filter_by(
        workspace_id=workspace.id,
        ecosystem=report['ecosystem'],
        name=report['name'],
    ).first()
    if result['verdict'] in RUNNABLE_VERDICTS:
        status = _INVENTORY_STATUS[result['verdict']]
        if inventory is None:
            inventory = WorkspacePackageInventory(
                workspace_id=workspace.id,
                ecosystem=report['ecosystem'],
                name=report['name'],
                version=report['version'],
                artifact_digest=report['artifact_digest'],
                status=status,
                last_decision_id=decision.id,
                installed_at=now,
                updated_at=now,
            )
            db.session.add(inventory)
        else:
            inventory.version = report['version']
            inventory.artifact_digest = report['artifact_digest']
            inventory.status = status
            inventory.last_decision_id = decision.id
            inventory.updated_at = now
    elif result['verdict'] == 'blocked' and result['reason_code'] == 'malicious_package' and inventory is not None:
        inventory.status = 'malicious'
        inventory.last_decision_id = decision.id
        inventory.updated_at = now

    append_platform_event(
        workspace,
        event_type='package',
        origin='gate',
        action='package.rescan' if report['is_rescan'] else 'package.download',
        actor='workspace-package-gate',
        target=f'{report["ecosystem"]}:{report["name"]}@{report["version"]}',
        outcome=result['verdict'],
        rule_id=result['reason_code'],
        policy_version=policy_version,
        data={
            'decision_id': decision.id,
            'request_id': report['request_id'],
            'ecosystem': report['ecosystem'],
            'name': report['name'],
            'version': report['version'],
            'reason_code': result['reason_code'],
            'verdict': result['verdict'],
            'scan_status': report['scan_status'],
            'cached': report['cached'],
            'is_rescan': report['is_rescan'],
            'malicious_finding_ids': [item['id'] for item in report['malicious_findings']],
            'vulnerability_ids': [item['id'] for item in report['vulnerabilities']],
            'remediation': result['remediation'],
        },
        occurred_at=now,
    )
    db.session.flush()
    return {
        'duplicate': False,
        'decision': serialize_decision(decision),
        'inventory': serialize_inventory(inventory) if inventory is not None else None,
    }


def list_package_decisions(workspace, limit=200):
    rows = (
        WorkspacePackageDecision.query.filter_by(workspace_id=workspace.id)
        .order_by(WorkspacePackageDecision.created_at.desc(), WorkspacePackageDecision.id.desc())
        .limit(max(1, min(int(limit), 1000)))
        .all()
    )
    return [serialize_decision(row) for row in reversed(rows)]


def list_inventory(workspace):
    rows = (
        WorkspacePackageInventory.query.filter_by(workspace_id=workspace.id)
        .order_by(WorkspacePackageInventory.name.asc())
        .all()
    )
    return [serialize_inventory(row) for row in rows]
