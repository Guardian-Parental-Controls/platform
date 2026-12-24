"""Guardian QEMU/KVM workspace runtime.

This package is a fixed QEMU/KVM process engine: it boots a caller-supplied
qcow2 base image in a per-workspace overlay and controls it over QMP. Guest OS
images, desktop stacks, 9p mount units and VNC clients are supplied elsewhere.
"""

from .errors import BoundaryError, QMPError, RuntimeFailure, VMError
from .qemu import build_vm_argv, verify_base_image
from .qmp import QMPClient
from .runtime import VMRuntime
from .spec import VMSpec

__all__ = [
    'BoundaryError',
    'QMPClient',
    'QMPError',
    'RuntimeFailure',
    'VMError',
    'VMRuntime',
    'VMSpec',
    'build_vm_argv',
    'verify_base_image',
]
__version__ = '0.1.0'
