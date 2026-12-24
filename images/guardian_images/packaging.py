"""Compatibility exports for signed guest bundle packaging.

The implementation lives in :mod:`guardian_images.bundle`; this module
provides the conventional ``packaging`` import path for callers that look for
a library packaging module.
"""

from .bundle import (
    BUNDLE_ARCHIVE_NAME,
    BUNDLE_FORMAT,
    BUNDLE_SIGNATURE_FORMAT,
    BUILDER_VERSION,
    DEFAULT_MAX_ARCHIVE_BYTES,
    OciArchiveInfo,
    bundle_signature_payload,
    canonical_manifest_bytes,
    inspect_oci_archive,
    load_bundle,
    load_command,
    package_image,
    save_command,
    verify_bundle,
    verify_bundle_signature,
)

package_bundle = package_image
verify_guest_bundle = verify_bundle
load_guest_bundle = load_bundle

__all__ = [
    'BUNDLE_ARCHIVE_NAME',
    'BUNDLE_FORMAT',
    'BUNDLE_SIGNATURE_FORMAT',
    'BUILDER_VERSION',
    'DEFAULT_MAX_ARCHIVE_BYTES',
    'OciArchiveInfo',
    'bundle_signature_payload',
    'canonical_manifest_bytes',
    'inspect_oci_archive',
    'load_bundle',
    'load_command',
    'load_guest_bundle',
    'package_bundle',
    'package_image',
    'save_command',
    'verify_bundle',
    'verify_bundle_signature',
    'verify_guest_bundle',
]
