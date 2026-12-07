"""Zero-Copy PyTorch / JAX / vLLM / NumPy DLPack v1.0 Bridge for TrajectDB.

Pure Python 3.9+ stdlib-only implementation (`ctypes`, `mmap`, `struct`, `os`) — ZERO external
dependencies required!

Features:
- Official `dmlc/dlpack` v1.0 C-ABI structures (`DLDevice`, `DLDataType`, `DLTensor`,
  `DLManagedTensor`, `DLPackVersion`, `DLManagedTensorVersioned`).
- Direct zero-copy `mmap` consumer for TrajectDB's lock-free SPSC `ShmTensorRing` (`TDBSHM01`),
  verifying Castagnoli CRC32C checksums and supporting out-of-order consumer slot retirement.
- Official Python Array API / DLPack protocol (`__dlpack__` & `__dlpack_device__`) returning
  real `PyCapsule("dltensor")` and DLPack v1.0 `PyCapsule("dltensor_versioned")` handles pointing
  directly into the shared-memory `mmap` address (ZERO memcpy!) with safe `PyCapsule` destructors
  and reference-counted `DLManagedTensor.deleter` callbacks.
- `TrajectDataLoader` iterator yielding batches seamlessly to `torch.from_dlpack()`,
  `jax.dlpack.from_dlpack()`, `numpy.from_dlpack()`, or zero-copy `memoryview`.
- Optional `NativeDlpackRingConsumer` binding directly to `libtrajectdb.{dylib,so}` C-ABI exports.
"""

from __future__ import annotations

import ctypes
import mmap
import os
import stat
import struct
import threading
import time
import weakref
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union

__all__ = [
    "DLPACK_MAJOR_VERSION",
    "DLPACK_MINOR_VERSION",
    "DLPACK_FLAG_BITMASK_READ_ONLY",
    "DLPACK_FLAG_BITMASK_IS_COPIED",
    "DLPACK_FLAG_BITMASK_IS_SUBBYTE_TYPE_PADDED",
    "KDL_CPU",
    "KDL_CUDA",
    "KDL_CUDA_HOST",
    "KDL_METAL",
    "KDL_INT",
    "KDL_UINT",
    "KDL_FLOAT",
    "KDL_BFLOAT",
    "KDL_BOOL",
    "DLDevice",
    "DLDataType",
    "DLTensor",
    "DLPackVersion",
    "DLManagedTensor",
    "DLManagedTensorVersioned",
    "ShmRingStats",
    "ShmRingReader",
    "ShmTensorView",
    "ShmTensorBatch",
    "TrajectDataLoader",
    "NativeDlpackRingConsumer",
    "crc32c",
    "active_dlpack_exports",
    "consume_dlpack_capsule",
]

# ── Official DLPack v1.0 Constants ───────────────────────────────────────────────────────────────

DLPACK_MAJOR_VERSION = 1
DLPACK_MINOR_VERSION = 0

DLPACK_FLAG_BITMASK_READ_ONLY = 1 << 0
DLPACK_FLAG_BITMASK_IS_COPIED = 1 << 1
DLPACK_FLAG_BITMASK_IS_SUBBYTE_TYPE_PADDED = 1 << 2

KDL_CPU = 1
KDL_CUDA = 2
KDL_CUDA_HOST = 3
KDL_OPENCL = 4
KDL_VULKAN = 7
KDL_METAL = 8
KDL_ROCM = 10

KDL_INT = 0
KDL_UINT = 1
KDL_FLOAT = 2
KDL_OPAQUE_HANDLE = 3
KDL_BFLOAT = 4
KDL_COMPLEX = 5
KDL_BOOL = 6

# ── Shared-Memory Ring Constants (exact binary parity with `src/storage/dlpack_feeder.rs`) ───────

SHM_RING_MAGIC = b"TDBSHM01"
SHM_RING_VERSION = 1
SHM_RING_HEADER_SIZE = 4096
SHM_SLOT_HEADER_SIZE = 128
SHM_BUNDLE_DESC_SIZE = 128
MAX_TENSOR_NDIM = 8
MAX_TENSOR_BYTES = 4 * 1024 * 1024 * 1024
MAX_BUNDLE_TENSORS = 32
MAX_SHM_RING_SLOTS = 65536
TENSOR_ALIGNMENT = 64
_U64_MAX = (1 << 64) - 1

SHM_RING_FLAG_CRC32C = 1 << 0

SLOT_KIND_SINGLE_TENSOR = 0
SLOT_KIND_RLVR_BATCH = 1
SLOT_KIND_VLA_BATCH = 2
SLOT_KIND_NAMED_BUNDLE = 3

# Header atomic offsets (matching `ShmRingHeader` cache-line layout)
_OFF_WRITE_SEQ = 64
_OFF_PRODUCER_CLOSED = 72
_OFF_TOTAL_BYTES_WRITTEN = 80
_OFF_TOTAL_BATCHES_PUSHED = 88
_OFF_READ_SEQ = 128
_OFF_TOTAL_BATCHES_POPPED = 136

_RING_GEOM_STRUCT = struct.Struct("<8sIIQQQQ")
_SLOT_HEADER_STRUCT = struct.Struct("<BBHIIIQQIIIIIIQ8I8I")
_BUNDLE_DESC_STRUCT = struct.Struct("<32sBBHIQQQ8I8I")

assert _SLOT_HEADER_STRUCT.size == SHM_SLOT_HEADER_SIZE
assert _BUNDLE_DESC_STRUCT.size == SHM_BUNDLE_DESC_SIZE


# ── Pure-Python Castagnoli CRC32C (bit-exact parity with Rust hardware CRC32C) ───────────────────

def _build_crc32c_table() -> Tuple[int, ...]:
    poly = 0x82F63B78
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ poly
            else:
                crc >>= 1
        table.append(crc)
    return tuple(table)


_CRC32C_TABLE = _build_crc32c_table()


def crc32c_append(initial: int, data: Union[bytes, bytearray, memoryview]) -> int:
    """Incrementally extend a Castagnoli CRC32C checksum (bit-exact parity with Rust `crc32c_append`)."""
    tbl = _CRC32C_TABLE
    crc = (initial ^ 0xFFFFFFFF) & 0xFFFFFFFF
    mv = memoryview(data).cast("B")
    try:
        for b in mv:
            crc = tbl[(crc ^ b) & 0xFF] ^ (crc >> 8)
    finally:
        mv.release()
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF


def crc32c(data: Union[bytes, bytearray, memoryview]) -> int:
    """Compute Castagnoli CRC32C checksum matching TrajectDB's hardware SSE4.2/ARMv8-CRC."""
    return crc32c_append(0, data)


def _validate_tensor_layout(
    dtype: "DLDataType",
    shape: Tuple[int, ...],
    strides: Tuple[int, ...],
    available_bytes: int,
    abs_off: int,
) -> None:
    """Strict layout validation with full parity against Rust `validate_tensor_layout`."""
    if len(shape) > MAX_TENSOR_NDIM:
        raise ValueError(f"tensor ndim {len(shape)} exceeds MAX_TENSOR_NDIM ({MAX_TENSOR_NDIM})")
    if len(strides) != len(shape):
        raise ValueError(f"strides length {len(strides)} does not match ndim {len(shape)}")

    code = int(dtype.code)
    bits = int(dtype.bits)
    lanes = int(dtype.lanes)
    if code < 0 or code > KDL_BOOL:
        raise ValueError(f"unknown DLDataType code {code}")
    if bits <= 0 or lanes <= 0:
        raise ValueError(f"invalid DLDataType bits={bits} lanes={lanes}")
    total_bits = bits * lanes
    if total_bits % 8 != 0:
        raise ValueError(f"sub-byte DLDataType ({total_bits} bits) is not byte-aligned")
    itemsize = total_bits // 8
    if itemsize <= 0:
        raise ValueError(f"invalid DLDataType itemsize {itemsize}")

    if abs_off < 0 or (abs_off % TENSOR_ALIGNMENT) != 0:
        raise ValueError(
            f"tensor offset {abs_off} is not {TENSOR_ALIGNMENT}-byte aligned"
        )
    if available_bytes < 0 or available_bytes > MAX_TENSOR_BYTES:
        raise ValueError(f"tensor available_bytes {available_bytes} out of bounds")

    numel = 1
    for axis, dim in enumerate(shape):
        if dim < 0:
            raise ValueError(f"negative tensor dimension {dim} at axis {axis}")
        numel *= dim
        if numel > _U64_MAX:
            raise ValueError("tensor shape numel overflow")

    logical_bytes = numel * itemsize
    if logical_bytes > MAX_TENSOR_BYTES:
        raise ValueError(
            f"tensor logical size {logical_bytes} bytes exceeds 4 GiB cap ({MAX_TENSOR_BYTES})"
        )

    active_axes: List[Tuple[int, int]] = []
    for axis, (dim, stride) in enumerate(zip(shape, strides)):
        if stride < 0:
            raise ValueError(f"negative stride {stride} at axis {axis}")
        if dim > 1:
            if stride == 0:
                raise ValueError(
                    f"zero-stride aliasing abuse rejected at axis {axis} (dim={dim})"
                )
            active_axes.append((stride, dim))

    active_axes.sort(key=lambda pair: pair[0])
    max_elem_idx = 0
    for stride, dim in active_axes:
        if stride <= max_elem_idx:
            raise ValueError(
                f"overlapping/aliasing tensor strides rejected (stride={stride} <= reachable={max_elem_idx})"
            )
        span = (dim - 1) * stride
        max_elem_idx += span
        if max_elem_idx > _U64_MAX:
            raise ValueError("stride extent overflow")

    if numel == 0:
        required_span_bytes = 0
    else:
        span_elems = max_elem_idx + 1
        if span_elems > _U64_MAX:
            raise ValueError("tensor span overflow")
        required_span_bytes = span_elems * itemsize
        if required_span_bytes > MAX_TENSOR_BYTES:
            raise ValueError(
                f"strided tensor span {required_span_bytes} bytes exceeds 4 GiB cap ({MAX_TENSOR_BYTES})"
            )

    if required_span_bytes > available_bytes:
        raise ValueError(
            f"tensor required span {required_span_bytes} bytes exceeds available {available_bytes} bytes"
        )


# ── Official DLPack v1.0 ctypes Structures ───────────────────────────────────────────────────────

class DLDevice(ctypes.Structure):
    _fields_ = [
        ("device_type", ctypes.c_int32),
        ("device_id", ctypes.c_int32),
    ]


class DLDataType(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_uint8),
        ("bits", ctypes.c_uint8),
        ("lanes", ctypes.c_uint16),
    ]

    @property
    def itemsize(self) -> int:
        return (int(self.bits) * int(self.lanes)) // 8

    @property
    def struct_format(self) -> str:
        c, b = int(self.code), int(self.bits)
        if c == KDL_FLOAT:
            if b == 32:
                return "f"
            if b == 64:
                return "d"
            if b == 16:
                return "e"
        elif c == KDL_INT:
            return {8: "b", 16: "h", 32: "i", 64: "q"}[b]
        elif c == KDL_UINT:
            return {8: "B", 16: "H", 32: "I", 64: "Q"}[b]
        elif c == KDL_BOOL and b == 8:
            return "?"
        raise ValueError(f"unsupported DLDataType for struct format: code={c}, bits={b}")

    @property
    def name(self) -> str:
        c, b = int(self.code), int(self.bits)
        if c == KDL_FLOAT:
            return f"float{b}"
        if c == KDL_BFLOAT:
            return f"bfloat{b}"
        if c == KDL_INT:
            return f"int{b}"
        if c == KDL_UINT:
            return f"uint{b}"
        if c == KDL_BOOL:
            return "bool"
        return f"dltype({c},{b},{int(self.lanes)})"


class DLTensor(ctypes.Structure):
    _fields_ = [
        ("data", ctypes.c_void_p),
        ("device", DLDevice),
        ("ndim", ctypes.c_int32),
        ("dtype", DLDataType),
        ("shape", ctypes.POINTER(ctypes.c_int64)),
        ("strides", ctypes.POINTER(ctypes.c_int64)),
        ("byte_offset", ctypes.c_uint64),
    ]


class DLPackVersion(ctypes.Structure):
    _fields_ = [
        ("major", ctypes.c_uint32),
        ("minor", ctypes.c_uint32),
    ]


class DLManagedTensor(ctypes.Structure):
    pass


_DELETER_FUNC = ctypes.CFUNCTYPE(None, ctypes.POINTER(DLManagedTensor))

DLManagedTensor._fields_ = [
    ("dl_tensor", DLTensor),
    ("manager_ctx", ctypes.c_void_p),
    ("deleter", _DELETER_FUNC),
]


class DLManagedTensorVersioned(ctypes.Structure):
    pass


_VERSIONED_DELETER_FUNC = ctypes.CFUNCTYPE(None, ctypes.POINTER(DLManagedTensorVersioned))

DLManagedTensorVersioned._fields_ = [
    ("version", DLPackVersion),
    ("manager_ctx", ctypes.c_void_p),
    ("deleter", _VERSIONED_DELETER_FUNC),
    ("flags", ctypes.c_uint64),
    ("dl_tensor", DLTensor),
]


# ── CPython PyCapsule C-API Bindings (safe across Python 3.9 - 3.15!) ────────────────────────────

# NOTE: PyCapsule_Destructor receives a borrowed `PyObject*` whose ob_refcnt is ALREADY 0 during
# capsule_dealloc! Declaring the argument as `c_void_p` (NOT `py_object`) avoids any Py_INCREF /
# Py_DECREF refcount resurrection bug on Python 3.12-3.15.
_PYCAPSULE_DESTRUCTOR = ctypes.CFUNCTYPE(None, ctypes.c_void_p)

_pyapi = ctypes.pythonapi

_PyCapsule_New = _pyapi.PyCapsule_New
_PyCapsule_New.argtypes = [ctypes.c_void_p, ctypes.c_char_p, _PYCAPSULE_DESTRUCTOR]
_PyCapsule_New.restype = ctypes.py_object

# Raw-pointer variants used inside capsule destructors (ob_refcnt == 0 safe)
_PyCapsule_IsValid_Raw = _pyapi.PyCapsule_IsValid
_PyCapsule_IsValid_Raw.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
_PyCapsule_IsValid_Raw.restype = ctypes.c_int

_PyCapsule_GetPointer_Raw = _pyapi.PyCapsule_GetPointer
_PyCapsule_GetPointer_Raw.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
_PyCapsule_GetPointer_Raw.restype = ctypes.c_void_p

# Safe Python-object variants for explicit consumer inspection/testing (PYFUNCTYPE keeps GIL held!)
_PyCapsule_IsValid_Obj = ctypes.PYFUNCTYPE(
    ctypes.c_int, ctypes.py_object, ctypes.c_char_p
)(ctypes.cast(_pyapi.PyCapsule_IsValid, ctypes.c_void_p).value)

_PyCapsule_GetPointer_Obj = ctypes.PYFUNCTYPE(
    ctypes.c_void_p, ctypes.py_object, ctypes.c_char_p
)(ctypes.cast(_pyapi.PyCapsule_GetPointer, ctypes.c_void_p).value)

_PyCapsule_GetName_Obj = ctypes.PYFUNCTYPE(
    ctypes.c_char_p, ctypes.py_object
)(ctypes.cast(_pyapi.PyCapsule_GetName, ctypes.c_void_p).value)

_PyCapsule_SetName_Obj = ctypes.PYFUNCTYPE(
    ctypes.c_int, ctypes.py_object, ctypes.c_char_p
)(ctypes.cast(_pyapi.PyCapsule_SetName, ctypes.c_void_p).value)

# Persistent C string buffers because PyCapsule_New stores the `const char*` without copying!
_NAME_DLTENSOR = ctypes.create_string_buffer(b"dltensor")
_NAME_USED_DLTENSOR = ctypes.create_string_buffer(b"used_dltensor")
_NAME_DLTENSOR_VERSIONED = ctypes.create_string_buffer(b"dltensor_versioned")
_NAME_USED_DLTENSOR_VERSIONED = ctypes.create_string_buffer(b"used_dltensor_versioned")


# ── Global Export Registry & Module-Level Trampoline Callbacks (Zero Leak / Zero Double-Free) ────

_EXPORTS_LOCK = threading.Lock()
_NEXT_EXPORT_ID = 1
_LIVE_DLPACK_EXPORTS: Dict[int, "_ExportHolder"] = {}


def active_dlpack_exports() -> int:
    """Return the number of currently live Python DLPack exports awaiting deleter invocation."""
    with _EXPORTS_LOCK:
        return len(_LIVE_DLPACK_EXPORTS)


class _ExportHolder:
    """Pins ctypes structs, shape/strides arrays, and the underlying ring lease until deleter runs."""

    __slots__ = ("managed", "shape_arr", "strides_arr", "lease", "copied_buf", "released")

    def __init__(
        self,
        managed: Union[DLManagedTensor, DLManagedTensorVersioned],
        shape_arr: Any,
        strides_arr: Any,
        lease: Optional["_SlotLease"],
        copied_buf: Optional[Any],
    ) -> None:
        self.managed = managed
        self.shape_arr = shape_arr
        self.strides_arr = strides_arr
        self.lease = lease
        self.copied_buf = copied_buf
        self.released = False

    def release(self) -> None:
        if not self.released:
            self.released = True
            if self.lease is not None:
                self.lease.release()
                self.lease = None
            self.copied_buf = None


def _release_export_token(token_id: int) -> None:
    if not token_id:
        return
    with _EXPORTS_LOCK:
        holder = _LIVE_DLPACK_EXPORTS.pop(token_id, None)
    if holder is not None:
        holder.release()


@_DELETER_FUNC
def _dlpack_deleter_trampoline(managed_ptr: Any) -> None:
    if not managed_ptr:
        return
    managed = managed_ptr.contents
    token = managed.manager_ctx
    if not token:
        return
    managed.manager_ctx = None
    managed.deleter = _DELETER_FUNC(0)
    managed.dl_tensor.data = None
    _release_export_token(int(token))


@_VERSIONED_DELETER_FUNC
def _dlpack_versioned_deleter_trampoline(managed_ptr: Any) -> None:
    if not managed_ptr:
        return
    managed = managed_ptr.contents
    token = managed.manager_ctx
    if not token:
        return
    managed.manager_ctx = None
    managed.deleter = _VERSIONED_DELETER_FUNC(0)
    managed.dl_tensor.data = None
    _release_export_token(int(token))


@_PYCAPSULE_DESTRUCTOR
def _capsule_destructor_legacy(cap_ptr: int) -> None:
    if not cap_ptr:
        return
    if _PyCapsule_IsValid_Raw(cap_ptr, _NAME_DLTENSOR):
        raw_ptr = _PyCapsule_GetPointer_Raw(cap_ptr, _NAME_DLTENSOR)
        if raw_ptr:
            managed_ptr = ctypes.cast(raw_ptr, ctypes.POINTER(DLManagedTensor))
            token = managed_ptr.contents.manager_ctx
            if token:
                managed_ptr.contents.manager_ctx = None
                managed_ptr.contents.deleter = _DELETER_FUNC(0)
                managed_ptr.contents.dl_tensor.data = None
                _release_export_token(int(token))


@_PYCAPSULE_DESTRUCTOR
def _capsule_destructor_versioned(cap_ptr: int) -> None:
    if not cap_ptr:
        return
    if _PyCapsule_IsValid_Raw(cap_ptr, _NAME_DLTENSOR_VERSIONED):
        raw_ptr = _PyCapsule_GetPointer_Raw(cap_ptr, _NAME_DLTENSOR_VERSIONED)
        if raw_ptr:
            managed_ptr = ctypes.cast(raw_ptr, ctypes.POINTER(DLManagedTensorVersioned))
            token = managed_ptr.contents.manager_ctx
            if token:
                managed_ptr.contents.manager_ctx = None
                managed_ptr.contents.deleter = _VERSIONED_DELETER_FUNC(0)
                managed_ptr.contents.dl_tensor.data = None
                _release_export_token(int(token))


# ── Shared-Memory Ring Reader & Reference-Counted Slot Lease ─────────────────────────────────────

class ShmRingStats:
    __slots__ = (
        "slot_count",
        "slot_stride_bytes",
        "write_seq",
        "read_seq",
        "pending_slots",
        "producer_closed",
        "total_bytes_written",
        "total_batches_pushed",
        "total_batches_popped",
    )

    def __init__(
        self,
        slot_count: int,
        slot_stride_bytes: int,
        write_seq: int,
        read_seq: int,
        producer_closed: bool,
        total_bytes_written: int,
        total_batches_pushed: int,
        total_batches_popped: int,
    ) -> None:
        self.slot_count = slot_count
        self.slot_stride_bytes = slot_stride_bytes
        self.write_seq = write_seq
        self.read_seq = read_seq
        self.pending_slots = max(0, write_seq - read_seq)
        self.producer_closed = producer_closed
        self.total_bytes_written = total_bytes_written
        self.total_batches_pushed = total_batches_pushed
        self.total_batches_popped = total_batches_popped


class _SlotLease:
    """Reference-counted lease pinning one `ShmTensorRing` slot across views and DLPack exports."""

    __slots__ = ("_reader", "_seq", "_lock", "_refcount")

    def __init__(self, reader: "ShmRingReader", seq: int, initial_refs: int = 1) -> None:
        self._reader = reader
        self._seq = seq
        self._lock = threading.Lock()
        self._refcount = initial_refs

    def acquire(self) -> "_SlotLease":
        with self._lock:
            if self._refcount <= 0:
                raise RuntimeError("attempted to acquire an already-released ShmSlotLease")
            self._refcount += 1
        return self

    def release(self) -> None:
        should_retire = False
        with self._lock:
            if self._refcount > 0:
                self._refcount -= 1
                if self._refcount == 0:
                    should_retire = True
        if should_retire:
            self._reader._retire_slot(self._seq)


def _validate_ring_path(path: str) -> None:
    if not path or "\x00" in path:
        raise ValueError("shared-memory ring path must be non-empty and contain no NUL bytes")
    norm = path.replace("\\", "/")
    parts = norm.split("/")
    if ".." in parts:
        raise PermissionError(f"path traversal ('..') rejected for ring path: {path}")
    # Walk ALL ancestor components rejecting symlinks (allowing macOS system `/tmp` and `/var`).
    is_abs = norm.startswith("/")
    cur = "/" if is_abs else ""
    non_empty = [p for p in parts if p and p != "."]
    if not non_empty:
        raise ValueError(f"shared-memory ring path must name a file: {path}")
    for comp in non_empty[:-1]:
        if cur in ("", "/"):
            cur = f"{cur}{comp}"
        else:
            cur = f"{cur}/{comp}"
        if cur in ("/tmp", "/var"):
            continue
        if os.path.islink(cur):
            raise PermissionError(f"symlink ancestor directory rejected for ring path: {cur}")
    if os.path.islink(path):
        raise PermissionError(f"symlink rejected for ring path: {path}")


class ShmRingReader:
    """Zero-copy `mmap` consumer for TrajectDB's POSIX shared-memory `ShmTensorRing`."""

    def __init__(self, path: str, *, verify_crc: bool = True) -> None:
        self._fd: int = -1
        self._mm: Optional[mmap.mmap] = None
        self._len: int = 0
        self._path: str = path
        self._lock = threading.RLock()
        self._closed_requested: bool = False
        self._active_leases: int = 0
        self._base_addr: int = 0
        self._mv_watchers: List[Tuple[Any, Callable[[], None]]] = []

        _validate_ring_path(path)
        flags = os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK
        fd = os.open(path, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError(f"ring path is not a regular file: {path}")
            if os.name == "posix" and (stat.S_IMODE(st.st_mode) & 0o077) != 0:
                raise PermissionError(
                    f"ring file permissions {oct(stat.S_IMODE(st.st_mode))} violate owner-only 0600"
                )
            file_len = st.st_size
            if file_len < SHM_RING_HEADER_SIZE:
                raise ValueError(f"corrupt shm ring: size {file_len} < {SHM_RING_HEADER_SIZE}")
            if file_len > MAX_TENSOR_BYTES:
                raise ValueError(f"corrupt shm ring: size {file_len} exceeds {MAX_TENSOR_BYTES}")
            mm = mmap.mmap(fd, file_len, access=mmap.ACCESS_WRITE)
        except Exception:
            os.close(fd)
            raise

        self._fd = fd
        self._mm = mm
        self._len = file_len

        # Obtain the exact virtual memory base address without keeping an exported PEP-3118 view.
        probe = (ctypes.c_uint8 * 1).from_buffer(mm, 0)
        self._base_addr = ctypes.addressof(probe)
        del probe

        try:
            magic, version, hdr_size, slot_count, slot_stride, slot_hdr_size, ring_flags = (
                _RING_GEOM_STRUCT.unpack_from(mm, 0)
            )
            if magic != SHM_RING_MAGIC:
                raise ValueError(f"corrupt shm ring magic: {magic!r}")
            if version != SHM_RING_VERSION:
                raise ValueError(f"unsupported shm ring version: {version}")
            if hdr_size != SHM_RING_HEADER_SIZE or slot_hdr_size != SHM_SLOT_HEADER_SIZE:
                raise ValueError("corrupt shm ring header sizes")
            if slot_count < 2 or slot_count > MAX_SHM_RING_SLOTS:
                raise ValueError(f"invalid shm ring slot_count: {slot_count}")
            if slot_stride < SHM_SLOT_HEADER_SIZE + TENSOR_ALIGNMENT or (slot_stride % TENSOR_ALIGNMENT) != 0:
                raise ValueError(f"invalid shm ring slot_stride_bytes: {slot_stride}")
            expected_total = SHM_RING_HEADER_SIZE + slot_count * slot_stride
            if expected_total > file_len:
                raise ValueError(
                    f"truncated shm ring: header requires {expected_total} bytes, got {file_len}"
                )
            initial_read = self._load_u64(_OFF_READ_SEQ)
            if initial_read >= _U64_MAX:
                raise ValueError("corrupt shm ring: read_seq is at u64::MAX")
        except Exception:
            mm.close()
            os.close(fd)
            self._mm = None
            self._fd = -1
            raise

        self.slot_count = int(slot_count)
        self.slot_stride_bytes = int(slot_stride)
        self.crc_enabled = bool(ring_flags & SHM_RING_FLAG_CRC32C)
        self.verify_crc = bool(verify_crc and self.crc_enabled)

        self._claimed_seq = initial_read
        self._next_retire = initial_read
        self._retired: set[int] = set()

    @property
    def base_addr(self) -> int:
        """Virtual address of the mapped shared-memory region (for zero-copy pointer checks)."""
        return self._base_addr

    @property
    def mapping_len(self) -> int:
        return self._len

    def _load_u64(self, offset: int) -> int:
        return int(ctypes.c_uint64.from_address(self._base_addr + offset).value)

    def _store_u64(self, offset: int, val: int) -> None:
        ctypes.c_uint64.from_address(self._base_addr + offset).value = val

    def _register_mv_watcher(self, wref: Any, rel_fn: Callable[[], None]) -> None:
        with self._lock:
            self._mv_watchers.append((wref, rel_fn))

    def _sweep_mv_watchers(self) -> None:
        to_release: List[Callable[[], None]] = []
        with self._lock:
            if not self._mv_watchers:
                return
            remaining: List[Tuple[Any, Callable[[], None]]] = []
            for wref, rel_fn in self._mv_watchers:
                mv = wref()
                if mv is None:
                    to_release.append(rel_fn)
                    continue
                try:
                    _ = mv.nbytes
                    remaining.append((wref, rel_fn))
                except ValueError:
                    # `mv.release()` has already been invoked!
                    to_release.append(rel_fn)
            self._mv_watchers = remaining
        for rel_fn in to_release:
            rel_fn()

    def stats(self) -> ShmRingStats:
        self._sweep_mv_watchers()
        with self._lock:
            if self._mm is None:
                raise RuntimeError("ShmRingReader is closed")
            return ShmRingStats(
                slot_count=self.slot_count,
                slot_stride_bytes=self.slot_stride_bytes,
                write_seq=self._load_u64(_OFF_WRITE_SEQ),
                read_seq=self._load_u64(_OFF_READ_SEQ),
                producer_closed=self._load_u64(_OFF_PRODUCER_CLOSED) != 0,
                total_bytes_written=self._load_u64(_OFF_TOTAL_BYTES_WRITTEN),
                total_batches_pushed=self._load_u64(_OFF_TOTAL_BATCHES_PUSHED),
                total_batches_popped=self._load_u64(_OFF_TOTAL_BATCHES_POPPED),
            )

    def _retire_slot(self, seq: int) -> None:
        with self._lock:
            if self._active_leases > 0:
                self._active_leases -= 1
            if seq == self._next_retire:
                if self._next_retire < _U64_MAX:
                    self._next_retire += 1
                    while self._next_retire in self._retired:
                        self._retired.remove(self._next_retire)
                        if self._next_retire >= _U64_MAX:
                            break
                        self._next_retire += 1
                if self._mm is not None:
                    self._store_u64(_OFF_READ_SEQ, self._next_retire)
            elif seq > self._next_retire:
                self._retired.add(seq)
            if self._closed_requested and self._active_leases == 0:
                self._close_unlocked()

    def _close_unlocked(self) -> None:
        if self._mm is not None:
            try:
                self._mm.close()
            except BufferError:
                # An exported PEP-3118 memoryview sub-slice still pins this mapping; keep open.
                return
            self._mm = None
            if self._fd >= 0:
                os.close(self._fd)
                self._fd = -1

    def close(self) -> None:
        """Close the ring mapping (safely deferred if exported DLPack/memoryview handles still reference slots)."""
        self._sweep_mv_watchers()
        with self._lock:
            self._closed_requested = True
            if self._active_leases == 0:
                self._close_unlocked()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def __enter__(self) -> "ShmRingReader":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def try_pop_batch(self) -> Tuple[str, Optional["ShmTensorBatch"]]:
        """Non-blocking pop returning `('ready', batch)`, `('empty', None)`, or `('closed', None)`."""
        self._sweep_mv_watchers()
        with self._lock:
            if self._mm is None:
                return ("closed", None)
            write_seq = self._load_u64(_OFF_WRITE_SEQ)
            if self._claimed_seq >= write_seq:
                if self._load_u64(_OFF_PRODUCER_CLOSED) != 0 and self._claimed_seq >= self._load_u64(
                    _OFF_WRITE_SEQ
                ):
                    return ("closed", None)
                return ("empty", None)

            seq = self._claimed_seq
            if seq >= _U64_MAX:
                raise ValueError("corrupt shm ring: claimed_seq reached u64::MAX")
            slot_idx = seq % self.slot_count
            slot_off = SHM_RING_HEADER_SIZE + slot_idx * self.slot_stride_bytes

            fields = _SLOT_HEADER_STRUCT.unpack_from(self._mm, slot_off)
            d_code, d_bits, d_lanes = fields[0], fields[1], fields[2]
            ndim, slot_kind, expected_crc = fields[3], fields[4], fields[5]
            byte_len, batch_seq = fields[6], fields[7]
            epoch, rank, world_size = fields[8], fields[9], fields[10]
            payload_offset, tensor_count, _reserved0, slot_flags = (
                fields[11],
                fields[12],
                fields[13],
                fields[14],
            )
            shape_raw = fields[15:23]
            strides_raw = fields[23:31]

            if batch_seq != seq:
                raise ValueError(
                    f"corrupt slot {seq}: batch_seq mismatch (header has {batch_seq}, expected {seq})"
                )

            if (
                payload_offset < SHM_SLOT_HEADER_SIZE
                or (payload_offset % TENSOR_ALIGNMENT) != 0
                or byte_len > MAX_TENSOR_BYTES
                or payload_offset + byte_len > self.slot_stride_bytes
                or slot_off + payload_offset + byte_len > self._len
            ):
                raise ValueError(
                    f"corrupt slot {seq}: payload_offset={payload_offset}, byte_len={byte_len}"
                )

            if self.verify_crc and self.crc_enabled:
                if (slot_flags & SHM_RING_FLAG_CRC32C) == 0:
                    raise ValueError(
                        f"corrupt slot {seq}: SHM_RING_FLAG_CRC32C flag cleared on CRC-enabled ring"
                    )
                hdr_bytes = bytearray(self._mm[slot_off : slot_off + SHM_SLOT_HEADER_SIZE])
                hdr_bytes[12:16] = b"\x00\x00\x00\x00"
                hdr_crc = crc32c_append(0, hdr_bytes)
                base_mv = memoryview(self._mm)
                try:
                    payload_mv = base_mv[
                        slot_off + payload_offset : slot_off + payload_offset + byte_len
                    ]
                    try:
                        actual_crc = crc32c_append(hdr_crc, payload_mv)
                    finally:
                        payload_mv.release()
                finally:
                    base_mv.release()
                if actual_crc != expected_crc:
                    raise ValueError(
                        f"CRC32C mismatch on slot {seq}: expected 0x{expected_crc:08x}, got 0x{actual_crc:08x}"
                    )

            # Stage and strictly validate ALL tensors BEFORE constructing `_SlotLease`,
            # incrementing `_active_leases`, or advancing `_claimed_seq`!
            parsed_specs: List[Tuple[str, int, DLDataType, Tuple[int, ...], Tuple[int, ...], int]] = []
            if slot_kind == SLOT_KIND_SINGLE_TENSOR:
                if ndim > MAX_TENSOR_NDIM:
                    raise ValueError(f"corrupt slot ndim {ndim}")
                dtype = DLDataType(d_code, d_bits, d_lanes)
                shape = tuple(int(shape_raw[i]) for i in range(ndim))
                strides = tuple(int(strides_raw[i]) for i in range(ndim))
                abs_off = slot_off + payload_offset
                _validate_tensor_layout(dtype, shape, strides, int(byte_len), abs_off)
                parsed_specs.append(("tensor", abs_off, dtype, shape, strides, int(byte_len)))
            else:
                if tensor_count == 0 or tensor_count > MAX_BUNDLE_TENSORS:
                    raise ValueError(f"corrupt bundle tensor_count {tensor_count}")
                desc_bytes = tensor_count * SHM_BUNDLE_DESC_SIZE
                if desc_bytes > byte_len:
                    raise ValueError("corrupt bundle descriptor table exceeds slot byte_len")
                for i in range(tensor_count):
                    df = _BUNDLE_DESC_STRUCT.unpack_from(
                        self._mm, slot_off + payload_offset + i * SHM_BUNDLE_DESC_SIZE
                    )
                    raw_name = df[0]
                    t_name = raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                    t_dtype = DLDataType(df[1], df[2], df[3])
                    t_ndim = int(df[4])
                    t_off = int(df[5])
                    t_len = int(df[6])
                    if (
                        t_ndim > MAX_TENSOR_NDIM
                        or t_off < payload_offset + desc_bytes
                        or (t_off % TENSOR_ALIGNMENT) != 0
                        or t_len > MAX_TENSOR_BYTES
                        or t_off + t_len > payload_offset + byte_len
                        or slot_off + t_off + t_len > self._len
                    ):
                        raise ValueError(f"corrupt bundle tensor {i} bounds")
                    t_shape = tuple(int(df[8 + j]) for j in range(t_ndim))
                    t_strides = tuple(int(df[16 + j]) for j in range(t_ndim))
                    abs_off = slot_off + t_off
                    _validate_tensor_layout(t_dtype, t_shape, t_strides, t_len, abs_off)
                    parsed_specs.append((t_name, abs_off, t_dtype, t_shape, t_strides, t_len))

            # All validations passed — now construct lease & views and advance `_claimed_seq`.
            lease = _SlotLease(self, seq, initial_refs=len(parsed_specs))
            self._active_leases += 1
            try:
                views = [
                    ShmTensorView(
                        name=t_name,
                        reader=self,
                        abs_off=t_abs_off,
                        data_ptr=self._base_addr + t_abs_off,
                        dtype=t_dtype,
                        shape=t_shape,
                        strides=t_strides,
                        nbytes=t_nbytes,
                        lease=lease,
                    )
                    for (t_name, t_abs_off, t_dtype, t_shape, t_strides, t_nbytes) in parsed_specs
                ]
            except Exception:
                self._active_leases -= 1
                raise

            self._claimed_seq = seq + 1
            popped = self._load_u64(_OFF_TOTAL_BATCHES_POPPED) + 1
            self._store_u64(_OFF_TOTAL_BATCHES_POPPED, popped)

            batch = ShmTensorBatch(
                batch_seq=int(batch_seq),
                epoch=int(epoch),
                rank=int(rank),
                world_size=int(world_size),
                slot_kind=int(slot_kind),
                crc32c=int(expected_crc),
                views=views,
            )
            return ("ready", batch)

    def pop_batch(self, timeout_s: float = 5.0) -> Optional["ShmTensorBatch"]:
        """Blocking pop returning the next zero-copy `ShmTensorBatch`, or `None` on producer EOF."""
        deadline = time.monotonic() + timeout_s
        spins = 0
        while True:
            status, batch = self.try_pop_batch()
            if status == "ready":
                return batch
            if status == "closed":
                return None
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"timed out after {timeout_s:.3f}s waiting for ShmTensorRing slot {self._claimed_seq}"
                )
            if spins < 32:
                spins += 1
            else:
                time.sleep(0.0002)


# ── Zero-Copy DLPack v1.0 Tensor View & Batch Containers ─────────────────────────────────────────

class ShmTensorView:
    """Zero-copy tensor view backed directly by a TrajectDB `ShmTensorRing` `mmap` slot.

    Implements the official Python Array API / DLPack v1.0 protocol (`__dlpack__` and
    `__dlpack_device__`), working seamlessly with:
    - `torch.from_dlpack(view)`
    - `jax.dlpack.from_dlpack(view)`
    - `numpy.from_dlpack(view)`
    - `view.memoryview()` (zero-copy stdlib view)
    """

    __slots__ = (
        "name",
        "_reader",
        "_abs_off",
        "_data_ptr",
        "dtype",
        "shape",
        "strides",
        "nbytes",
        "_lease",
        "_released",
    )

    def __init__(
        self,
        *,
        name: str,
        reader: ShmRingReader,
        abs_off: int,
        data_ptr: int,
        dtype: DLDataType,
        shape: Tuple[int, ...],
        strides: Tuple[int, ...],
        nbytes: int,
        lease: _SlotLease,
    ) -> None:
        self.name = name
        self._reader = reader
        self._abs_off = int(abs_off)
        self._data_ptr = int(data_ptr)
        self.dtype = dtype
        self.shape = shape
        self.strides = strides
        self.nbytes = int(nbytes)
        self._lease: Optional[_SlotLease] = lease
        self._released = False

    @property
    def data_ptr(self) -> int:
        """Exact virtual memory address inside the `mmap` slot (zero-copy!)."""
        return self._data_ptr

    @property
    def itemsize(self) -> int:
        return self.dtype.itemsize

    @property
    def device(self) -> Tuple[int, int]:
        return (KDL_CPU, 0)

    def __dlpack_device__(self) -> Tuple[int, int]:
        return (KDL_CPU, 0)

    def __dlpack__(
        self,
        *,
        stream: Optional[Any] = None,
        max_version: Optional[Tuple[int, int]] = None,
        dl_device: Optional[Tuple[int, int]] = None,
        copy: Optional[bool] = None,
    ) -> Any:
        """Export this tensor as a zero-copy DLPack `PyCapsule` (`dltensor` or `dltensor_versioned`)."""
        global _NEXT_EXPORT_ID
        if self._released or self._lease is None:
            raise BufferError("ShmTensorView has already been released")
        if dl_device is not None and tuple(dl_device) != (KDL_CPU, 0):
            raise BufferError(
                f"cannot export CPU shared-memory tensor directly to device {dl_device}"
            )
        _ = stream  # CPU device requires no stream synchronization

        ndim = len(self.shape)
        shape_arr = (ctypes.c_int64 * ndim)(*self.shape) if ndim > 0 else None
        strides_arr = (ctypes.c_int64 * ndim)(*self.strides) if ndim > 0 else None
        shape_ptr = ctypes.cast(shape_arr, ctypes.POINTER(ctypes.c_int64)) if shape_arr is not None else None
        strides_ptr = (
            ctypes.cast(strides_arr, ctypes.POINTER(ctypes.c_int64)) if strides_arr is not None else None
        )

        copied_buf: Optional[Any] = None
        if copy:
            copied_buf = (ctypes.c_uint8 * max(1, self.nbytes))()
            if self.nbytes > 0:
                ctypes.memmove(ctypes.addressof(copied_buf), self._data_ptr, self.nbytes)
            export_ptr = ctypes.addressof(copied_buf) if self.nbytes > 0 else 0
            lease_ref: Optional[_SlotLease] = None
            flags = DLPACK_FLAG_BITMASK_IS_COPIED
        else:
            export_ptr = self._data_ptr if self.nbytes > 0 else 0
            lease_ref = self._lease.acquire()
            flags = DLPACK_FLAG_BITMASK_READ_ONLY

        dl_tensor = DLTensor(
            data=export_ptr,
            device=DLDevice(KDL_CPU, 0),
            ndim=ndim,
            dtype=DLDataType(self.dtype.code, self.dtype.bits, self.dtype.lanes),
            shape=shape_ptr,
            strides=strides_ptr,
            byte_offset=0,
        )

        use_versioned = max_version is not None and int(max_version[0]) >= 1

        with _EXPORTS_LOCK:
            token_id = _NEXT_EXPORT_ID
            _NEXT_EXPORT_ID += 1
            if use_versioned:
                managed: Union[DLManagedTensor, DLManagedTensorVersioned] = DLManagedTensorVersioned(
                    version=DLPackVersion(DLPACK_MAJOR_VERSION, DLPACK_MINOR_VERSION),
                    manager_ctx=ctypes.c_void_p(token_id),
                    deleter=_dlpack_versioned_deleter_trampoline,
                    flags=flags,
                    dl_tensor=dl_tensor,
                )
            else:
                managed = DLManagedTensor(
                    dl_tensor=dl_tensor,
                    manager_ctx=ctypes.c_void_p(token_id),
                    deleter=_dlpack_deleter_trampoline,
                )
            holder = _ExportHolder(managed, shape_arr, strides_arr, lease_ref, copied_buf)
            _LIVE_DLPACK_EXPORTS[token_id] = holder

        try:
            if use_versioned:
                return _PyCapsule_New(
                    ctypes.addressof(managed),
                    _NAME_DLTENSOR_VERSIONED,
                    _capsule_destructor_versioned,
                )
            return _PyCapsule_New(
                ctypes.addressof(managed),
                _NAME_DLTENSOR,
                _capsule_destructor_legacy,
            )
        except Exception:
            _release_export_token(token_id)
            raise

    def memoryview(self) -> memoryview:
        """Return a zero-copy Python `memoryview` directly over the `mmap` tensor payload.

        Slices `memoryview(reader._mm)` directly so CPython's PEP-3118 buffer export counter
        prevents premature `munmap`, and pins the slot lease until the returned view is released.
        """
        if self._released or self._lease is None:
            raise BufferError("ShmTensorView has already been released")
        if self.nbytes == 0:
            return memoryview(b"")
        mm = self._reader._mm
        if mm is None:
            raise BufferError("ShmRingReader mapping is closed")
        base_mv = memoryview(mm)
        try:
            mv = base_mv[self._abs_off : self._abs_off + self.nbytes]
        finally:
            base_mv.release()

        lease_ref = self._lease.acquire()
        released_flag = [False]
        flag_lock = threading.Lock()

        def _release_mv_lease() -> None:
            should_release = False
            with flag_lock:
                if not released_flag[0]:
                    released_flag[0] = True
                    should_release = True
            if should_release:
                lease_ref.release()

        weakref.finalize(mv, _release_mv_lease)
        self._reader._register_mv_watcher(weakref.ref(mv), _release_mv_lease)
        return mv

    def read_flat(self) -> Tuple[Any, ...]:
        """Decode flat elements directly from the `mmap` slot (stdlib-only helper for verification)."""
        if self.nbytes == 0:
            return ()
        fmt = self.dtype.struct_format
        count = self.nbytes // self.itemsize
        with self.memoryview() as mv:
            return struct.unpack(f"<{count}{fmt}", mv)

    def to_numpy(self) -> Any:
        import numpy as np  # type: ignore[import-not-found]

        return np.from_dlpack(self)

    def to_torch(self) -> Any:
        import torch  # type: ignore[import-not-found]

        return torch.from_dlpack(self)

    def to_jax(self) -> Any:
        import jax.dlpack  # type: ignore[import-not-found]

        return jax.dlpack.from_dlpack(self)

    def release(self) -> None:
        if not self._released:
            self._released = True
            if self._lease is not None:
                self._lease.release()
                self._lease = None
            self._reader._sweep_mv_watchers()

    def __del__(self) -> None:
        try:
            self.release()
        except Exception:
            pass

    def __enter__(self) -> "ShmTensorView":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


class ShmTensorBatch:
    """Zero-copy batch of one or more named `ShmTensorView`s popped from a `ShmTensorRing` slot."""

    def __init__(
        self,
        *,
        batch_seq: int,
        epoch: int,
        rank: int,
        world_size: int,
        slot_kind: int,
        crc32c: int,
        views: Sequence[ShmTensorView],
    ) -> None:
        self.batch_seq = batch_seq
        self.epoch = epoch
        self.rank = rank
        self.world_size = world_size
        self.slot_kind = slot_kind
        self.crc32c = crc32c
        self._views: List[ShmTensorView] = list(views)
        self._by_name: Dict[str, ShmTensorView] = {v.name: v for v in self._views}

    @property
    def tensor(self) -> ShmTensorView:
        return self._views[0]

    def keys(self) -> List[str]:
        return [v.name for v in self._views]

    def items(self) -> List[Tuple[str, ShmTensorView]]:
        return [(v.name, v) for v in self._views]

    def __len__(self) -> int:
        return len(self._views)

    def __contains__(self, name: str) -> bool:
        return name in self._by_name

    def __getitem__(self, key: Union[str, int]) -> ShmTensorView:
        if isinstance(key, int):
            return self._views[key]
        return self._by_name[key]

    def release(self) -> None:
        """Release all `ShmTensorView` handles in this batch (exported DLPack tensors stay pinned)."""
        for v in self._views:
            v.release()

    def __enter__(self) -> "ShmTensorBatch":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


class TrajectDataLoader:
    """Zero-copy streaming DataLoader iterating batches from a TrajectDB `ShmTensorRing`.

    Supports `framework=None` (yields `ShmTensorBatch` of `ShmTensorView`), `"torch"`,
    `"jax"`, or `"numpy"` (converts every tensor in each batch zero-copy via `from_dlpack`!).
    """

    def __init__(
        self,
        ring_path: str,
        *,
        timeout_s: float = 5.0,
        verify_crc: bool = True,
        framework: Optional[str] = None,
    ) -> None:
        if framework not in (None, "torch", "jax", "numpy"):
            raise ValueError(f"unsupported framework {framework!r}; expected None, 'torch', 'jax', or 'numpy'")
        self._reader = ShmRingReader(ring_path, verify_crc=verify_crc)
        self.timeout_s = float(timeout_s)
        self.framework = framework

    @property
    def reader(self) -> ShmRingReader:
        return self._reader

    def stats(self) -> ShmRingStats:
        return self._reader.stats()

    def close(self) -> None:
        self._reader.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def __enter__(self) -> "TrajectDataLoader":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __iter__(self) -> Iterator[Any]:
        return self

    def __next__(self) -> Any:
        batch = self._reader.pop_batch(timeout_s=self.timeout_s)
        if batch is None:
            raise StopIteration
        if self.framework is None:
            return batch
        try:
            converted: Dict[str, Any] = {}
            for name, view in batch.items():
                if self.framework == "torch":
                    converted[name] = view.to_torch()
                elif self.framework == "jax":
                    converted[name] = view.to_jax()
                elif self.framework == "numpy":
                    converted[name] = view.to_numpy()
            return converted
        finally:
            # Exported framework tensors now hold their own lease refs via DLPack manager_ctx.
            batch.release()


# ── Pure-Stdlib DLPack PyCapsule Consumer Helper (simulates torch/jax/numpy.from_dlpack) ─────────

def consume_dlpack_capsule(capsule: Any) -> Dict[str, Any]:
    """Consume a DLPack `PyCapsule` following the official DLPack consumer ownership protocol.

    Renames the capsule from `"dltensor"` -> `"used_dltensor"` (or `"dltensor_versioned"` ->
    `"used_dltensor_versioned"`), inspects `DLTensor` fields without copying any data bytes, and
    returns a dict with metadata, raw pointer, and a `release()` callback that invokes `deleter`.
    """
    raw_name = _PyCapsule_GetName_Obj(capsule)
    released = False
    release_lock = threading.Lock()
    if raw_name == b"dltensor":
        ptr = _PyCapsule_GetPointer_Obj(capsule, _NAME_DLTENSOR)
        if not ptr:
            raise ValueError("DLPack capsule carries a null pointer")
        if _PyCapsule_SetName_Obj(capsule, _NAME_USED_DLTENSOR) != 0:
            raise RuntimeError("PyCapsule_SetName failed")
        managed_ptr = ctypes.cast(ptr, ctypes.POINTER(DLManagedTensor))
        managed = managed_ptr.contents
        t = managed.dl_tensor
        version = None
        flags = 0

        def _release() -> None:
            nonlocal released
            with release_lock:
                if released:
                    return
                released = True
            if managed.deleter:
                managed.deleter(managed_ptr)

    elif raw_name == b"dltensor_versioned":
        ptr = _PyCapsule_GetPointer_Obj(capsule, _NAME_DLTENSOR_VERSIONED)
        if not ptr:
            raise ValueError("DLPack versioned capsule carries a null pointer")
        if _PyCapsule_SetName_Obj(capsule, _NAME_USED_DLTENSOR_VERSIONED) != 0:
            raise RuntimeError("PyCapsule_SetName failed")
        managed_v_ptr = ctypes.cast(ptr, ctypes.POINTER(DLManagedTensorVersioned))
        managed_v = managed_v_ptr.contents
        t = managed_v.dl_tensor
        version = (int(managed_v.version.major), int(managed_v.version.minor))
        flags = int(managed_v.flags)

        def _release() -> None:
            nonlocal released
            with release_lock:
                if released:
                    return
                released = True
            if managed_v.deleter:
                managed_v.deleter(managed_v_ptr)

    else:
        raise ValueError(f"capsule is not an active DLPack capsule (name={raw_name!r})")

    ndim = int(t.ndim)
    shape = tuple(int(t.shape[i]) for i in range(ndim)) if ndim > 0 and t.shape else ()
    strides = tuple(int(t.strides[i]) for i in range(ndim)) if ndim > 0 and t.strides else ()
    dtype = DLDataType(t.dtype.code, t.dtype.bits, t.dtype.lanes)
    numel = 1
    for d in shape:
        numel *= d
    nbytes = numel * dtype.itemsize
    effective_ptr = (int(t.data) + int(t.byte_offset)) if t.data else 0

    return {
        "data_ptr": effective_ptr,
        "device": (int(t.device.device_type), int(t.device.device_id)),
        "ndim": ndim,
        "dtype": dtype,
        "shape": shape,
        "strides": strides,
        "byte_offset": int(t.byte_offset),
        "nbytes": nbytes,
        "version": version,
        "flags": flags,
        "release": _release,
    }


# ── Optional Direct `libtrajectdb` C-ABI Consumer Binding ────────────────────────────────────────

class NativeDlpackRingConsumer:
    """Direct C-ABI binding to `libtrajectdb.{dylib,so}` (`tdb_dlpack_*` exported symbols)."""

    def __init__(self, lib_path: str, ring_path: str) -> None:
        self._handle: Optional[int] = None
        self._lib: Any = None
        lib = ctypes.CDLL(lib_path)
        lib.tdb_dlpack_abi_version.argtypes = []
        lib.tdb_dlpack_abi_version.restype = ctypes.c_uint32

        lib.tdb_dlpack_open_ring.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        lib.tdb_dlpack_open_ring.restype = ctypes.c_void_p

        lib.tdb_dlpack_pop_tensor.argtypes = [ctypes.c_void_p]
        lib.tdb_dlpack_pop_tensor.restype = ctypes.POINTER(DLManagedTensor)

        lib.tdb_dlpack_close_ring.argtypes = [ctypes.c_void_p]
        lib.tdb_dlpack_close_ring.restype = None

        self._lib = lib
        self.abi_version = int(lib.tdb_dlpack_abi_version())
        raw_path = ring_path.encode("utf-8")
        handle = lib.tdb_dlpack_open_ring(raw_path, len(raw_path))
        if not handle:
            raise RuntimeError(f"tdb_dlpack_open_ring failed for {ring_path!r}")
        self._handle = int(handle)

    def pop_dlpack_capsule(self) -> Optional[Any]:
        """Pop the next zero-copy `DLManagedTensor*` from Rust and wrap it in a `PyCapsule('dltensor')`."""
        if not self._handle:
            return None
        ptr = self._lib.tdb_dlpack_pop_tensor(self._handle)
        if not ptr:
            return None
        raw_addr = ctypes.cast(ptr, ctypes.c_void_p).value
        try:
            return _PyCapsule_New(raw_addr, _NAME_DLTENSOR, _NATIVE_CAPSULE_DESTRUCTOR)
        except Exception:
            if ptr.contents.deleter:
                ptr.contents.deleter(ptr)
            raise

    def close(self) -> None:
        if self._handle and self._lib is not None:
            handle = self._handle
            self._handle = None
            self._lib.tdb_dlpack_close_ring(handle)

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def __enter__(self) -> "NativeDlpackRingConsumer":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


@_PYCAPSULE_DESTRUCTOR
def _NATIVE_CAPSULE_DESTRUCTOR(cap_ptr: int) -> None:
    if not cap_ptr:
        return
    if _PyCapsule_IsValid_Raw(cap_ptr, _NAME_DLTENSOR):
        raw_ptr = _PyCapsule_GetPointer_Raw(cap_ptr, _NAME_DLTENSOR)
        if raw_ptr:
            mp = ctypes.cast(raw_ptr, ctypes.POINTER(DLManagedTensor))
            if mp.contents.deleter:
                mp.contents.deleter(mp)
