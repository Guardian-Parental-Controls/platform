"""Workspace catalogue entries exposed by the MVP control plane.

The MVP ships profile *references*, not runnable images. A supervisor reports
whether a matching signed image is actually present during its preflight. The
control plane deliberately has no image-URL field: image resolution belongs to
the endpoint supervisor and its signed local catalogue.
"""

from __future__ import annotations

from copy import deepcopy

from src.workspaces.errors import WorkspaceValidationError

PROFILES = {
    'starter': {
        'key': 'starter',
        'label': 'Starter workspace',
        'description': 'Isolated Linux desktop with a browser, editor and starter Python/web toolchains.',
        'profile_version': 'mvp-1',
        'runtime': 'rootless-podman',
        'requires_vm': False,
        'network_lane': 'web_and_package_gate',
        'real_internet_allowed': True,
        'tools': ['browser', 'editor', 'terminal', 'python', 'node'],
        'isolation_summary': [
            'Separate unprivileged identity and rootless container',
            'No host home, devices, LAN, metadata service or runtime socket',
            'Only the workspace gateway can provide web and package traffic',
        ],
        'maturity': 'mvp-profile-reference',
    },
    'security-lab': {
        'key': 'security-lab',
        'label': 'Security Lab',
        'description': 'Separate VM profile for deliberately vulnerable practice targets, synthetic data and no real internet.',
        'profile_version': 'mvp-1',
        'runtime': 'kvm-vm',
        'requires_vm': True,
        'network_lane': 'isolated_lab_only',
        'real_internet_allowed': False,
        'tools': ['browser', 'editor', 'terminal', 'python', 'practice-targets'],
        'isolation_summary': [
            'Explicitly named VM profile, never silently used as a normal workspace',
            'Synthetic data, no real credentials and a sinkhole network',
            'Cannot be reached by a normal workspace by changing policy',
        ],
        'maturity': 'mvp-profile-reference',
    },
}

DEFAULT_PROFILE_KEY = 'starter'


def list_profiles() -> list[dict]:
    return [deepcopy(PROFILES[key]) for key in ('starter', 'security-lab')]


def get_profile(key: str) -> dict:
    profile = PROFILES.get((key or '').strip())
    if not profile:
        raise WorkspaceValidationError('Choose a workspace profile from the catalogue.', code='unknown_profile')
    return deepcopy(profile)
