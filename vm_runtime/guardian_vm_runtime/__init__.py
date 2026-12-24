"""Guardian QEMU/KVM workspace runtime.

This package is a fixed QEMU/KVM process engine: it boots a caller-supplied
qcow2 base image in a per-workspace overlay and controls it over QMP. Guest OS
images, desktop stacks, 9p mount units and VNC clients are supplied elsewhere.
"""

from .errors import BoundaryError, QMPError, RuntimeFailure, VMError
from .qemu import (
    SINKHOLE_GUEST_HOST,
    SINKHOLE_GUEST_IP,
    SINKHOLE_GUEST_PORT,
    SINKHOLE_NETCAT_PATH,
    SINKHOLE_NETDEV_ID,
    build_vm_argv,
    verify_base_image,
)
from .qmp import QMPClient
from .runtime import VMRuntime
from .spec import VMSpec

__all__ = [
    'BoundaryError',
    'QMPClient',
    'QMPError',
    'RuntimeFailure',
    'SINKHOLE_GUEST_HOST',
    'SINKHOLE_GUEST_IP',
    'SINKHOLE_GUEST_PORT',
    'SINKHOLE_NETCAT_PATH',
    'SINKHOLE_NETDEV_ID',
    'VMError',
    'VMRuntime',
    'VMSpec',
    'build_vm_argv',
    'verify_base_image',
]
__version__ = '0.1.0'
