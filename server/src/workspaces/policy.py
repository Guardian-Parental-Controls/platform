"""One validated policy model shared by automatic, guided and technical views.

The control plane only accepts declarative settings. The isolation boundary is a
constant in this module, not a policy value: no presentation mode or technical
setting can widen it. Widening requires a separately named research VM profile.
"""

from __future__ import annotations

from copy import deepcopy

from src.workspaces.errors import PolicyBoundaryError, WorkspaceValidationError

ACTIONS = ('export_file', 'share', 'publish', 'project_network_grant', 'hardware_access')
EDITABLE_ACTIONS = ('export_file', 'share', 'publish', 'project_network_grant')
ACTION_LABELS = {
    'export_file': 'File export',
    'share': 'Sharing a project',
    'publish': 'Publishing a project',
    'project_network_grant': 'Project network access',
    'hardware_access': 'Hardware access',
}
PRESENTATION_MODES = ('automatic', 'guided', 'technical')
AGE_PROFILES = ('under8', 'eight12', 'teen')
AGE_PROFILE_LABELS = {
    'under8': 'Under 8',
    'eight12': '8 to 12',
    'teen': 'Teen',
}
CONTENT_CATEGORIES = (
    'sexual_content',
    'graphic_violence',
    'self_harm_encouragement',
    'hateful_targeting',
    'substance_promotion',
)
CONTENT_CATEGORY_LABELS = {
    'sexual_content': 'Sexual content',
    'graphic_violence': 'Graphic violence',
    'self_harm_encouragement': 'Encouragement of self-harm',
    'hateful_targeting': 'Targeting or hate toward a group',
    'substance_promotion': 'Promotion of substances',
}

BOUNDARY_INVARIANTS = {
    'host_home_mounted': False,
    'host_device_access': False,
    'container_socket': False,
    'lan_access': False,
    'metadata_access': False,
    'direct_registry_egress': False,
    'package_gate_required': True,
    'gpu_access': False,
    'usb_access': False,
    'privilege_escalation': False,
    'raw_sockets': False,
    'nested_virtualization': False,
    'public_network_bypass': False,
}

_BOUNDARY_KEYS = {
    'isolation',
    'host_access',
    'host_home',
    'home_mount',
    'mount_host_home',
    'host_home_mounted',
    'host_device_access',
    'container_socket',
    'docker_socket',
    'allow_lan',
    'lan_access',
    'metadata_access',
    'direct_registry_egress',
    'allow_registry_egress',
    'package_gate_required',
    'allow_gpu',
    'gpu_access',
    'allow_usb',
    'usb_access',
    'privilege_escalation',
    'allow_privilege_escalation',
    'raw_sockets',
    'allow_raw_sockets',
    'nested_virtualization',
    'public_network_bypass',
    'bypass_gateway',
}

DEFAULT_POLICY = {
    'presentation_mode': 'automatic',
    'packages': {
        'allow_unscanned': True,
    },
    'network': {
        'web_enabled': True,
        'allow_project_grants': True,
    },
    'review': {
        'external_actions': {
            'export_file': 'review',
            'share': 'review',
            'publish': 'review',
            'project_network_grant': 'review',
            'hardware_access': 'blocked_in_normal_workspace',
        },
    },
    'content': {
        'age_profile': 'eight12',
        'blocked_categories': ['graphic_violence', 'self_harm_encouragement', 'sexual_content'],
    },
    'audit': {
        'retention_days': 90,
    },
    'quotas': {
        'cpu_cores': 2,
        'memory_mb': 4096,
        'disk_mb': 20480,
        'session_minutes': 120,
    },
    'updates': {
        'channel': 'stable',
    },
    'backups': {
        'enabled': False,
        'interval_minutes': 60,
        'keep': 3,
    },
}


def default_policy() -> dict:
    return deepcopy(DEFAULT_POLICY)


def immutable_boundary() -> dict:
    return deepcopy(BOUNDARY_INVARIANTS)


def _walk_boundary_keys(value):
    if isinstance(value, dict):
        for key, child in value.items():
            if str(key).strip().lower() in _BOUNDARY_KEYS:
                return True
            if _walk_boundary_keys(child):
                return True
    elif isinstance(value, list):
        return any(_walk_boundary_keys(item) for item in value)
    return False


def _require_dict(value, path):
    if not isinstance(value, dict):
        raise WorkspaceValidationError(f'{path} must be an object.', code='invalid_policy')
    return value


def _require_bool(value, path):
    if not isinstance(value, bool):
        raise WorkspaceValidationError(f'{path} must be true or false.', code='invalid_policy')
    return value


def _require_int(value, path, minimum, maximum):
    if isinstance(value, bool) or not isinstance(value, int):
        raise WorkspaceValidationError(f'{path} must be a whole number.', code='invalid_policy')
    if value < minimum or value > maximum:
        raise WorkspaceValidationError(
            f'{path} must be between {minimum} and {maximum}.',
            code='invalid_policy',
        )
    return value


def _reject_unknown(mapping, allowed, path):
    for key in mapping:
        if key not in allowed:
            raise WorkspaceValidationError(
                f'Unknown policy setting: {path}.{key}',
                code='unknown_policy_setting',
            )


def _apply_patch(base: dict, patch: dict, path: str = '') -> None:
    """Merge a partial, validated-shaped patch into a copy of the full policy."""
    for key, value in patch.items():
        dotted = f'{path}.{key}' if path else key
        if key == 'blocked_categories':
            base[key] = deepcopy(value)
            continue
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _apply_patch(base[key], value, dotted)
        else:
            base[key] = deepcopy(value)


def normalize_policy(settings, base=None) -> dict:
    """Validate a full or partial policy and return a complete normalized copy."""
    if settings is None:
        settings = {}
    if not isinstance(settings, dict):
        raise WorkspaceValidationError('Policy settings must be an object.', code='invalid_policy')
    if _walk_boundary_keys(settings):
        raise PolicyBoundaryError(
            'This is a fixed isolation boundary, not a policy setting. Host, LAN, GPU or USB access requires a separately named VM/research profile.',
            details={'boundary': immutable_boundary()},
        )

    _reject_unknown(
        settings,
        {'presentation_mode', 'packages', 'network', 'review', 'content', 'audit', 'quotas', 'updates', 'backups'},
        'policy',
    )
    result = deepcopy(base if base is not None else DEFAULT_POLICY)
    _apply_patch(result, settings)

    mode = result.get('presentation_mode')
    if mode not in PRESENTATION_MODES:
        raise WorkspaceValidationError('Presentation mode must be automatic, guided or technical.', code='invalid_policy')

    packages = _require_dict(result.get('packages'), 'packages')
    _reject_unknown(packages, {'allow_unscanned'}, 'packages')
    _require_bool(packages.get('allow_unscanned'), 'packages.allow_unscanned')

    network = _require_dict(result.get('network'), 'network')
    _reject_unknown(network, {'web_enabled', 'allow_project_grants'}, 'network')
    _require_bool(network.get('web_enabled'), 'network.web_enabled')
    _require_bool(network.get('allow_project_grants'), 'network.allow_project_grants')

    review = _require_dict(result.get('review'), 'review')
    _reject_unknown(review, {'external_actions'}, 'review')
    actions = _require_dict(review.get('external_actions'), 'review.external_actions')
    _reject_unknown(actions, set(ACTIONS), 'review.external_actions')
    for action in ACTIONS:
        if action not in actions:
            raise WorkspaceValidationError(f'review.external_actions.{action} is required.', code='invalid_policy')
        value = actions[action]
        if action == 'hardware_access':
            if value != 'blocked_in_normal_workspace':
                raise PolicyBoundaryError(
                    'Hardware access is not available in a normal workspace. Use a separately named VM/research profile with explicit grants.',
                )
        elif value not in {'review', 'blocked'}:
            raise WorkspaceValidationError(
                f'{ACTION_LABELS[action]} can be checked by review or blocked, but cannot skip the outward-action gate.',
                code='gate_bypass_not_allowed',
            )

    content = _require_dict(result.get('content'), 'content')
    _reject_unknown(content, {'age_profile', 'blocked_categories'}, 'content')
    if content.get('age_profile') not in AGE_PROFILES:
        raise WorkspaceValidationError('Choose a supported age profile.', code='invalid_policy')
    categories = content.get('blocked_categories')
    if not isinstance(categories, list) or any(not isinstance(item, str) for item in categories):
        raise WorkspaceValidationError('content.blocked_categories must be a list.', code='invalid_policy')
    unknown_categories = [item for item in categories if item not in CONTENT_CATEGORIES]
    if unknown_categories:
        raise WorkspaceValidationError(
            f'Unknown content category: {unknown_categories[0]}',
            code='invalid_policy',
        )
    content['blocked_categories'] = sorted(set(categories))

    audit = _require_dict(result.get('audit'), 'audit')
    _reject_unknown(audit, {'retention_days'}, 'audit')
    _require_int(audit.get('retention_days'), 'audit.retention_days', 7, 365)

    quotas = _require_dict(result.get('quotas'), 'quotas')
    _reject_unknown(quotas, {'cpu_cores', 'memory_mb', 'disk_mb', 'session_minutes'}, 'quotas')
    _require_int(quotas.get('cpu_cores'), 'quotas.cpu_cores', 1, 4)
    _require_int(quotas.get('memory_mb'), 'quotas.memory_mb', 512, 8192)
    _require_int(quotas.get('disk_mb'), 'quotas.disk_mb', 512, 51200)
    _require_int(quotas.get('session_minutes'), 'quotas.session_minutes', 15, 480)

    updates = _require_dict(result.get('updates'), 'updates')
    _reject_unknown(updates, {'channel'}, 'updates')
    if updates.get('channel') != 'stable':
        raise WorkspaceValidationError('Only the stable update channel is available in this MVP.', code='invalid_policy')

    backups = _require_dict(result.get('backups'), 'backups')
    _reject_unknown(backups, {'enabled', 'interval_minutes', 'keep'}, 'backups')
    _require_bool(backups.get('enabled'), 'backups.enabled')
    _require_int(backups.get('interval_minutes'), 'backups.interval_minutes', 15, 1440)
    _require_int(backups.get('keep'), 'backups.keep', 1, 10)

    return result


def merge_policy_patch(current, patch) -> dict:
    if current is None:
        current = default_policy()
    if patch is None:
        patch = {}
    if not isinstance(patch, dict):
        raise WorkspaceValidationError('Policy settings must be an object.', code='invalid_policy')
    if _walk_boundary_keys(patch):
        raise PolicyBoundaryError(
            'This is a fixed isolation boundary, not a policy setting. Host, LAN, GPU or USB access requires a separately named VM/research profile.',
            details={'boundary': immutable_boundary()},
        )
    merged = deepcopy(current)
    _apply_patch(merged, patch)
    return normalize_policy(merged)


def _effect(path, old, new):
    if path == 'presentation_mode':
        return f'Parent view switches from {old.capitalize()} to {new.capitalize()}.'
    if path == 'packages.allow_unscanned':
        return (
            'Unscanned downloads are labelled and kept inside the workspace.'
            if new
            else 'Unscanned downloads are blocked in this workspace.'
        )
    if path == 'network.web_enabled':
        return (
            'Web access is available through the Guardian gateway.'
            if new
            else 'Web browsing is turned off for this workspace.'
        )
    if path == 'network.allow_project_grants':
        return (
            'Projects can request a reviewed network grant.'
            if new
            else 'Projects cannot request network access grants.'
        )
    if path.startswith('review.external_actions.'):
        action = path.rsplit('.', 1)[1]
        label = ACTION_LABELS.get(action, action)
        return (
            f'{label} is checked before it can leave the workspace.'
            if new == 'review'
            else f'{label} is not available in this workspace.'
        )
    if path == 'content.age_profile':
        return f'Content profile is now {AGE_PROFILE_LABELS.get(new, new)}.'
    if path == 'content.blocked_categories':
        added = sorted(set(new) - set(old))
        removed = sorted(set(old) - set(new))
        parts = []
        if added:
            parts.append('added ' + ', '.join(CONTENT_CATEGORY_LABELS.get(item, item) for item in added))
        if removed:
            parts.append('removed ' + ', '.join(CONTENT_CATEGORY_LABELS.get(item, item) for item in removed))
        return 'Content categories: ' + '; '.join(parts) + '.' if parts else 'Content categories unchanged.'
    if path == 'audit.retention_days':
        return f'Activity records are kept for {new} days.'
    if path.startswith('quotas.'):
        labels = {
            'cpu_cores': 'CPU cores',
            'memory_mb': 'memory in MB',
            'disk_mb': 'disk quota in MB',
            'session_minutes': 'session length in minutes',
        }
        return f'{labels.get(path.rsplit(".", 1)[1], path)} set to {new}.'
    if path == 'updates.channel':
        return f'Image update channel set to {new}.'
    if path == 'backups.enabled':
        return (
            'Scheduled project snapshots are on for this workspace.'
            if new
            else 'Scheduled project snapshots are off for this workspace.'
        )
    if path == 'backups.interval_minutes':
        return f'Scheduled snapshots run every {new} minutes while the workspace is running.'
    if path == 'backups.keep':
        return f'The last {new} scheduled snapshots are kept on this device.'
    return f'{path} changed from {old!r} to {new!r}.'


def _diff_policies(old, new, path=''):
    changes = []
    for key in sorted(set(old) | set(new)):
        dotted = f'{path}.{key}' if path else key
        before = old.get(key)
        after = new.get(key)
        if isinstance(before, dict) and isinstance(after, dict):
            changes.extend(_diff_policies(before, after, dotted))
        elif before != after:
            changes.append({
                'path': dotted,
                'from': before,
                'to': after,
                'effect': _effect(dotted, before, after),
            })
    return changes


def preview_policy(current, proposed) -> dict:
    current_normalized = normalize_policy(current)
    proposed_normalized = normalize_policy(proposed, base=current_normalized)
    changes = _diff_policies(current_normalized, proposed_normalized)
    return {
        'settings': proposed_normalized,
        'changes': changes,
        'changed': bool(changes),
        'boundary': immutable_boundary(),
        'mode': proposed_normalized['presentation_mode'],
    }


def resolve_policy(layers) -> dict:
    """Resolve household -> child -> workspace -> project layers in order."""
    result = default_policy()
    for index, layer in enumerate(layers or []):
        if layer is None:
            continue
        if not isinstance(layer, dict):
            raise WorkspaceValidationError(f'Policy layer {index + 1} must be an object.', code='invalid_policy')
        result = merge_policy_patch(result, layer)
    return result


def extract_policy_patch(settings) -> dict:
    """Validate a partial policy and return only the settings it overrides.

    The returned mapping is suitable for storage as a household, child or
    workspace layer: omitted keys inherit from lower layers/defaults.
    """
    if settings is None:
        settings = {}
    if not isinstance(settings, dict):
        raise WorkspaceValidationError('Policy settings must be an object.', code='invalid_policy')
    full = normalize_policy(settings)
    patch = {}
    if 'presentation_mode' in settings:
        patch['presentation_mode'] = full['presentation_mode']
    for section in ('packages', 'network', 'audit', 'quotas', 'updates', 'backups'):
        if section in settings:
            patch[section] = {
                key: deepcopy(full[section][key])
                for key in settings[section]
            }
    if 'content' in settings:
        content = {}
        if 'age_profile' in settings['content']:
            content['age_profile'] = full['content']['age_profile']
        if 'blocked_categories' in settings['content']:
            content['blocked_categories'] = deepcopy(full['content']['blocked_categories'])
        patch['content'] = content
    if 'review' in settings:
        review = {}
        if 'external_actions' in settings['review']:
            review['external_actions'] = {
                key: full['review']['external_actions'][key]
                for key in settings['review']['external_actions']
            }
        patch['review'] = review
    return patch


def prune_policy_patch(patch: dict, base: dict) -> dict:
    """Drop layer values that are identical to the inherited base policy."""
    result = {}
    for key, value in patch.items():
        inherited = base.get(key)
        if isinstance(value, dict) and isinstance(inherited, dict):
            nested = prune_policy_patch(value, inherited)
            if nested:
                result[key] = nested
        elif value != inherited:
            result[key] = deepcopy(value)
    return result


def describe_effects(preview: dict) -> list[str]:
    return [change['effect'] for change in preview.get('changes', [])]
