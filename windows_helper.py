"""NTFS qualification worker. Use an inherited private command pipe."""

import base64
from contextlib import ExitStack, contextmanager
import ctypes as C
from ctypes import wintypes as W
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import ntpath
import queue
import re
import secrets
import struct
import sys
import threading
import time

KERNEL = C.WinDLL("kernel32", use_last_error=True)
NT = C.WinDLL("ntdll")
ADVAPI = C.WinDLL("advapi32", use_last_error=True)
DIRECTORY = 0x10
REPARSE = 0x400
CHUNK = 512 * 1024
MAX_OBJECT = 8 * 1024**3
QUOTA = MAX_OBJECT * 2
TTL = 1800
FILE_LIST_DIRECTORY = 1
FILE_WRITE_DATA = 2
FILE_APPEND_DATA = 4
DELETE = 0x10000
READ_CONTROL = 0x20000
WRITE_DAC = 0x40000
STAGE_ACCESS = FILE_WRITE_DATA | DELETE | READ_CONTROL | WRITE_DAC
RENAME_EX = 65
DISPOSITION_EX = 64
RESERVED = ".switchboard-staging"
PROBE_PREFIX = ".switchboard-permissions-"
STAGE_NAME = re.compile(r"stage-[0-9a-f]{48}\Z")
DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|CLOCK\$|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³])\Z", re.I)


class UnicodeName(C.Structure):
    _fields_ = [("length", W.USHORT), ("capacity", W.USHORT), ("text", W.LPWSTR)]


class ObjectAttributes(C.Structure):
    _fields_ = [("length", W.ULONG), ("root", W.HANDLE), ("name", C.POINTER(UnicodeName)),
                ("flags", W.ULONG), ("security", W.LPVOID), ("quality", W.LPVOID)]


class IoStatus(C.Structure):
    _fields_ = [("status", C.c_ssize_t), ("information", C.c_size_t)]


class RenameInformation(C.Structure):
    _fields_ = [("replace", W.DWORD), ("destination", W.HANDLE), ("length", W.ULONG), ("name", W.WCHAR * 1)]


class FileInformation(C.Structure):
    _fields_ = [("attributes", W.DWORD), ("created", W.FILETIME), ("accessed", W.FILETIME),
                ("modified", W.FILETIME), ("serial", W.DWORD), ("size_high", W.DWORD),
                ("size_low", W.DWORD), ("links", W.DWORD), ("index_high", W.DWORD),
                ("index_low", W.DWORD)]


def bind(library, name, result, *arguments):
    function = getattr(library, name)
    function.restype = result
    function.argtypes = arguments
    return function


close_handle = bind(KERNEL, "CloseHandle", W.BOOL, W.HANDLE)
create_file = bind(KERNEL, "CreateFileW", W.HANDLE, W.LPCWSTR, W.DWORD, W.DWORD,
                   W.LPVOID, W.DWORD, W.DWORD, W.HANDLE)
handle_information = bind(KERNEL, "GetFileInformationByHandle", W.BOOL, W.HANDLE, C.POINTER(FileInformation))
extended_information = bind(KERNEL, "GetFileInformationByHandleEx", W.BOOL,
                            W.HANDLE, C.c_int, W.LPVOID, W.DWORD)
volume_information = bind(KERNEL, "GetVolumeInformationByHandleW", W.BOOL, W.HANDLE, W.LPWSTR, W.DWORD,
                          C.POINTER(W.DWORD), C.POINTER(W.DWORD), C.POINTER(W.DWORD), W.LPWSTR, W.DWORD)
drive_type = bind(KERNEL, "GetDriveTypeW", W.UINT, W.LPCWSTR)
dos_device = bind(KERNEL, "QueryDosDeviceW", W.DWORD, W.LPCWSTR, W.LPWSTR, W.DWORD)
file_type = bind(KERNEL, "GetFileType", W.DWORD, W.HANDLE)
compare_ordinal = bind(KERNEL, "CompareStringOrdinal", C.c_int, W.LPCWSTR, C.c_int,
                       W.LPCWSTR, C.c_int, W.BOOL)
seek = bind(KERNEL, "SetFilePointerEx", W.BOOL, W.HANDLE, C.c_longlong, W.LPVOID, W.DWORD)
read_file = bind(KERNEL, "ReadFile", W.BOOL, W.HANDLE, W.LPVOID, W.DWORD, C.POINTER(W.DWORD), W.LPVOID)
flush = bind(KERNEL, "FlushFileBuffers", W.BOOL, W.HANDLE)
truncate = bind(KERNEL, "SetEndOfFile", W.BOOL, W.HANDLE)
local_free = bind(KERNEL, "LocalFree", W.HLOCAL, W.HLOCAL)
get_security = bind(ADVAPI, "GetKernelObjectSecurity", W.BOOL, W.HANDLE, W.DWORD, W.LPVOID,
                    W.DWORD, C.POINTER(W.DWORD))
set_raw_security = bind(ADVAPI, "SetKernelObjectSecurity", W.BOOL, W.HANDLE, W.DWORD, W.LPVOID)
get_owner = bind(ADVAPI, "GetSecurityDescriptorOwner", W.BOOL, W.LPVOID,
                 C.POINTER(W.LPVOID), C.POINTER(W.BOOL))
get_dacl = bind(ADVAPI, "GetSecurityDescriptorDacl", W.BOOL, W.LPVOID,
                C.POINTER(W.BOOL), C.POINTER(W.LPVOID), C.POINTER(W.BOOL))
get_sacl = bind(ADVAPI, "GetSecurityDescriptorSacl", W.BOOL, W.LPVOID,
                C.POINTER(W.BOOL), C.POINTER(W.LPVOID), C.POINTER(W.BOOL))
get_sd_control = bind(ADVAPI, "GetSecurityDescriptorControl", W.BOOL, W.LPVOID,
                      C.POINTER(W.USHORT), C.POINTER(W.DWORD))
set_security = bind(ADVAPI, "SetSecurityInfo", W.DWORD, W.HANDLE, C.c_int, W.DWORD,
                    W.LPVOID, W.LPVOID, W.LPVOID, W.LPVOID)
open_token = bind(ADVAPI, "OpenProcessToken", W.BOOL, W.HANDLE, W.DWORD, C.POINTER(W.HANDLE))
token_info = bind(ADVAPI, "GetTokenInformation", W.BOOL, W.HANDLE, C.c_int,
                  W.LPVOID, W.DWORD, C.POINTER(W.DWORD))
sid_to_string = bind(ADVAPI, "ConvertSidToStringSidW", W.BOOL, W.LPVOID, C.POINTER(W.LPWSTR))
sddl_to_descriptor = bind(ADVAPI, "ConvertStringSecurityDescriptorToSecurityDescriptorW", W.BOOL,
                          W.LPCWSTR, W.DWORD, C.POINTER(W.LPVOID), C.POINTER(W.ULONG))
write_file = bind(KERNEL, "WriteFile", W.BOOL, W.HANDLE, W.LPCVOID, W.DWORD, C.POINTER(W.DWORD), W.LPVOID)
set_information = bind(NT, "NtSetInformationFile", W.LONG, W.HANDLE, C.POINTER(IoStatus),
                       W.LPVOID, W.ULONG, W.ULONG)
create_relative = bind(NT, "NtCreateFile", W.LONG, C.POINTER(W.HANDLE), W.DWORD, C.POINTER(ObjectAttributes),
                       C.POINTER(IoStatus), W.LPVOID, W.DWORD, W.DWORD, W.DWORD, W.DWORD, W.LPVOID, W.DWORD)
query_directory = bind(NT, "NtQueryDirectoryFile", W.LONG, W.HANDLE, W.HANDLE, W.LPVOID, W.LPVOID,
                       C.POINTER(IoStatus), W.LPVOID, W.ULONG, W.ULONG, C.c_ubyte, W.LPVOID, C.c_ubyte)
dos_error = bind(NT, "RtlNtStatusToDosError", W.ULONG, W.LONG)


class Failure(Exception):
    def __init__(self, code, **extra):
        self.payload = dict(code=code, definitive=True, **extra)


def checked(result):
    if not result:
        windows_error(C.get_last_error())
    return result


def windows_error(number):
    code = {
        2: "not_found", 3: "not_found", 5: "permission_denied",
        21: "source_unavailable", 32: "source_unavailable", 33: "source_unavailable",
        80: "conflict", 112: "storage_exhausted", 145: "directory_not_empty", 183: "conflict",
        87: "operation_not_supported", 123: "invalid_path", 206: "invalid_path", 267: "invalid_path",
        4390: "invalid_path", 4393: "invalid_path",
    }.get(number, "source_unavailable")
    raise Failure(code)


def is_reserved(name):
    key = name.casefold()
    return key == RESERVED or key.startswith(PROBE_PREFIX)


def validate(name, internal=False):
    if (not name or name in (".", "..") or len(name.encode("utf-16-le")) > 510
            or (not internal and is_reserved(name)) or name[-1] in ". "
            or any(c in '<>:"/\\|?*' or ord(c) < 32 for c in name)
            or DEVICE.fullmatch(name.partition(".")[0].rstrip(" "))):
        raise Failure("invalid_path")


def file_time(value):
    return value.dwHighDateTime << 32 | value.dwLowDateTime


def stable_id(handle, info):
    # FILE_ID_INFO carries the full 128-bit file ID and 64-bit volume serial.
    record = C.create_string_buffer(24)
    checked(extended_information(handle, 18, record, len(record)))
    return [record.raw[:8].hex(), record.raw[8:].hex(), str(file_time(info.created))]


def info(handle):
    result = FileInformation()
    checked(handle_information(handle, C.byref(result)))
    if file_type(handle) != 1 or result.attributes & REPARSE:
        raise Failure("invalid_path")
    if not result.attributes & DIRECTORY and result.links != 1:
        raise Failure("invalid_path")
    return result


def case_sensitive(directory):
    flags = W.DWORD()
    checked(extended_information(directory, 23, C.byref(flags), C.sizeof(flags)))
    return bool(flags.value & 1)


def opened_name(handle):
    # FileNormalizedNameInfo resolves the actual spelling of the opened leaf.
    record = C.create_string_buffer(65540)
    checked(extended_information(handle, 24, record, len(record)))
    size = struct.unpack_from("<I", record)[0]
    if size > len(record) - 4 or size % 2:
        raise Failure("source_unavailable")
    return record.raw[4:4 + size].decode("utf-16-le").rsplit("\\", 1)[-1]


def native_child(stack, parent, name, access=0, disposition=1, options=0, *,
                 security=None, sharing=7, internal=False):
    validate(name, internal)
    sensitive = case_sensitive(parent)
    text = C.create_unicode_buffer(name)
    length = len(name.encode("utf-16-le"))
    path = UnicodeName(length, length + 2, C.cast(text, W.LPWSTR))
    attrs = ObjectAttributes(C.sizeof(ObjectAttributes), parent, C.pointer(path),
                             0 if sensitive else 0x40, security, None)
    handle, ios = W.HANDLE(), IoStatus()
    status = create_relative(C.byref(handle), 0x100080 | access, C.byref(attrs), C.byref(ios),
                             None, 0, sharing, disposition, 0x00200020 | options, None, 0)
    if status < 0:
        windows_error(dos_error(status))
    stack.callback(close_handle, handle)
    return handle, sensitive


def child(stack, parent, name, volume, access=0, *, internal=False):
    # The kernel opens a single name relative to the verified parent handle.
    # Inspect the opened object before using its data or applying a mutation.
    handle, sensitive = native_child(stack, parent, name, access, internal=internal)
    result = info(handle)
    if stable_id(handle, result)[0] != volume:
        raise Failure("invalid_path")
    actual = opened_name(handle)
    if not internal and is_reserved(actual):
        raise Failure("invalid_path")
    if compare_ordinal(actual, -1, name, -1, not sensitive) != 2:
        raise Failure("ambiguous_name")
    return handle, result


def root_at(stack, location):
    drive, tail = ntpath.splitdrive(location)
    if not re.fullmatch(r"[a-zA-Z]:", drive) or not tail.startswith("\\"):
        raise Failure("invalid_path")
    mount = drive.upper() + "\\"
    device = C.create_unicode_buffer(1024)
    checked(dos_device(drive.upper(), device, len(device)))
    if drive_type(mount) != 3 or not re.fullmatch(r"\\Device\\HarddiskVolume[0-9]+", device.value, re.I):
        raise Failure("operation_not_supported")
    volume_handle = create_file(mount, 0x100080, 7, None, 3, 0x02200000, None)
    if volume_handle == W.HANDLE(-1).value:
        windows_error(C.get_last_error())
    stack.callback(close_handle, volume_handle)
    storage = C.create_unicode_buffer(32)
    checked(volume_information(volume_handle, None, 0, None, None, None, storage, len(storage)))
    if storage.value != "NTFS":
        raise Failure("operation_not_supported")
    target, metadata = volume_handle, info(volume_handle)
    volume = stable_id(target, metadata)[0]
    chain = [stable_id(target, metadata)]
    segments = [segment for segment in tail.split("\\") if segment]
    for index, segment in enumerate(segments):
        target, metadata = child(stack, target, segment, volume, access=FILE_LIST_DIRECTORY if index == len(segments) - 1 else 0)
        if not metadata.attributes & DIRECTORY:
            raise Failure("invalid_path")
        chain.append(stable_id(target, metadata))
    if len(chain) == 1:
        raise Failure("invalid_path")
    return target, metadata, chain


def names(directory):
    ios = IoStatus()
    buffer = C.create_string_buffer(65536)
    restart = True
    while True:
        status = query_directory(directory, None, None, None, C.byref(ios), buffer, len(buffer),
                                 12, 0, None, restart)
        restart = False
        if status & 0xFFFFFFFF in (0x80000006, 0xC000000F):
            return
        if status < 0:
            windows_error(dos_error(status))
        offset = 0
        data = buffer.raw[:ios.information]
        if not data:
            raise Failure("source_unavailable")
        while offset < len(data):
            next_entry, _, size = struct.unpack_from("<III", data, offset)
            if size > len(data) - offset - 12 or size % 2:
                raise Failure("source_unavailable")
            yield data[offset + 12:offset + 12 + size].decode("utf-16-le", errors="surrogatepass")
            if not next_entry:
                break
            if next_entry < 12 + size:
                raise Failure("source_unavailable")
            offset += next_entry


def permissions(handle):
    needed = W.DWORD()
    C.set_last_error(0)
    get_security(handle, 0x15, None, 0, C.byref(needed))
    if C.get_last_error() != 122 or not 0 < needed.value <= 256 * 1024:
        raise Failure("source_unavailable")
    descriptor = C.create_string_buffer(needed.value)
    checked(get_security(handle, 0x15, descriptor, len(descriptor), C.byref(needed)))
    return descriptor


def acl_part(descriptor, function):
    present, defaulted, address = W.BOOL(), W.BOOL(), W.LPVOID()
    checked(function(descriptor, C.byref(present), C.byref(address), C.byref(defaulted)))
    if not present or not address:
        return None, b""
    header = C.string_at(address, 8)
    length, count = struct.unpack_from("<HH", header, 2)
    if length < 8:
        raise Failure("source_unavailable")
    raw = C.string_at(address, length)
    used = 8
    for _ in range(count):
        if used + 4 > length:
            raise Failure("source_unavailable")
        size = struct.unpack_from("<H", raw, used + 2)[0]
        if size < 4 or used + size > length:
            raise Failure("source_unavailable")
        used += size
    return address, raw[:1] + raw[8:used]


def sid_string(sid):
    text = W.LPWSTR()
    checked(sid_to_string(sid, C.byref(text)))
    try:
        return text.value
    finally:
        local_free(C.cast(text, W.HLOCAL))


def owner(descriptor):
    sid, defaulted = W.LPVOID(), W.BOOL()
    checked(get_owner(descriptor, C.byref(sid), C.byref(defaulted)))
    if not sid:
        raise Failure("source_unavailable")
    return sid_string(sid)


def caller_sid():
    token, need = W.HANDLE(), W.DWORD()
    checked(open_token(W.HANDLE(-1), 8, C.byref(token)))
    try:
        token_info(token, 1, None, 0, C.byref(need))
        if not 0 < need.value <= 4096:
            raise Failure("source_unavailable")
        record = C.create_string_buffer(need.value)
        checked(token_info(token, 1, record, len(record), C.byref(need)))
        return sid_string(C.cast(record, C.POINTER(W.LPVOID))[0])
    finally:
        close_handle(token)


def protected_dacl(descriptor):
    control, revision = W.USHORT(), W.DWORD()
    checked(get_sd_control(descriptor, C.byref(control), C.byref(revision)))
    return bool(control.value & 0x1000)


@contextmanager
def private_directory_acl(sid):
    descriptor = W.LPVOID()
    checked(sddl_to_descriptor(f"D:P(A;OICI;FA;;;{sid})", 1, C.byref(descriptor), None))
    try:
        yield descriptor
    finally:
        local_free(descriptor)


def stage_directory(stack, root_handle, root, sid):
    folder, meta = child(stack, root_handle, RESERVED, root["identity"][0],
                         FILE_LIST_DIRECTORY | READ_CONTROL, internal=True)
    descriptor = permissions(folder)
    with private_directory_acl(sid) as expected:
        same_acl = acl_part(expected, get_dacl)[1] == acl_part(descriptor, get_dacl)[1]
    if (stable_id(folder, meta) != root.get("stage") or owner(descriptor) != sid
            or not same_acl or not protected_dacl(descriptor)):
        raise Failure("source_unavailable")
    return folder


def copy_publication_permissions(stage, target, sid):
    source, before = permissions(target), permissions(stage)
    if owner(source) != sid or owner(before) != sid:
        raise Failure("permission_denied")
    # Keep mandatory integrity unchanged. Moving a stage with a different
    # label would change local access, so fail before publication.
    if acl_part(source, get_sacl)[1] != acl_part(before, get_sacl)[1]:
        raise Failure("operation_not_supported")
    install_dacl(stage, source)


def install_dacl(handle, descriptor):
    address, raw = acl_part(descriptor, get_dacl)
    if not address:
        raise Failure("operation_not_supported")
    if protected_dacl(descriptor):
        code = set_security(handle, 1, 0x80000004, None, None, address, None)
        if code:
            windows_error(code)
    else:
        checked(set_raw_security(handle, 0x4, descriptor))
    after = permissions(handle)
    if raw != acl_part(after, get_dacl)[1] or protected_dacl(after) != protected_dacl(descriptor):
        raise Failure("operation_not_supported")


def apply(handle, action, specification):
    status = set_information(handle, C.byref(IoStatus()), C.byref(specification), C.sizeof(specification), action)
    if status < 0:
        windows_error(dos_error(status))


def move(handle, destination, leaf, replace=False):
    encoded = leaf.encode("utf-16-le")
    allocation = max(C.sizeof(RenameInformation), RenameInformation.name.offset + len(encoded))
    record = C.create_string_buffer(allocation)
    header = RenameInformation.from_buffer(record)
    header.replace = 0x1 | 0x2 if replace else 0
    header.destination, header.length = destination.value, len(encoded)
    C.memmove(C.addressof(record) + RenameInformation.name.offset, encoded, len(encoded))
    apply(handle, RENAME_EX, record)


def remove(handle):
    apply(handle, DISPOSITION_EX, W.DWORD(0x1 | 0x2))


def write_complete(handle, data):
    if data:
        count = W.DWORD()
        if not write_file(handle, data, len(data), C.byref(count), None) or count.value != len(data):
            raise RuntimeError("Write completion could not be established")


class Stage:
    def __init__(self, folder, args):
        self.stack = ExitStack()
        self.path = "stage-" + secrets.token_hex(24)
        try:
            self.handle, _ = native_child(self.stack, folder, self.path, STAGE_ACCESS, 2, 0x40, sharing=0)
            self.identity = stable_id(self.handle, info(self.handle))
        except BaseException:
            self.stack.close()
            raise
        self.args = args
        self.total = int(args["size"])
        self.expires = time.monotonic() + TTL
        self.offset = 0
        self.latest = None
        self.digest = hashlib.sha256()
        self.state = "staging"

    def status(self):
        expires = datetime.now(timezone.utc) + timedelta(seconds=self.expires - time.monotonic())
        return dict(transferId=self.args["transferId"], state=self.state, nextOffset=str(self.offset),
                    chunkBytes=CHUNK, expiresAt=expires.isoformat(timespec="milliseconds").replace("+00:00", "Z"))

    def verify(self, stack, folder):
        handle, current = child(stack, folder, self.path, self.identity[0])
        if stable_id(handle, current) != self.identity:
            raise Failure("source_unavailable")

    def close(self, delete=True, force=False):
        if self.handle is None:
            return
        try:
            if delete:
                # The held file identity pins the provider-owned stage.
                remove(self.handle)
        except Failure:
            if not force:
                raise
        self.stack.close()
        self.handle = None


def size(info):
    return info.size_high << 32 | info.size_low


def modified(info):
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    return (epoch + timedelta(microseconds=file_time(info.modified) // 10)).isoformat(
        timespec="milliseconds").replace("+00:00", "Z")


def entry(path, metadata, display):
    directory = bool(metadata.attributes & DIRECTORY)
    value = dict(path=path, name=path[-1] if path else display,
                 kind="directory" if directory else "file", modifiedAt=modified(metadata))
    if not directory:
        value["size"] = str(size(metadata))
    return value


class Worker:
    def __init__(self):
        self.roots = {}
        self.disabled = set()
        self.key = secrets.token_bytes(32)
        self.stages = {}
        self.locks = ExitStack()
        self.sid = caller_sid()

    def initialize(self, roots):
        chains = []
        for root in roots:
            if root["mode"] not in ("read-only", "read-write"):
                raise Failure("invalid_arguments")
            with ExitStack() as stack:
                handle, _, chain = root_at(stack, root["path"])
                if chain[-1] != root["identity"]:
                    raise Failure("source_unavailable")
                if any(chain[-1] in old or old[-1] in chain for old in chains):
                    raise Failure("conflict")
                chains.append(chain)
                if root.get("stage"):
                    folder = stage_directory(stack, handle, root, self.sid)
                    lock, _ = native_child(self.locks, folder, "worker-lock", FILE_WRITE_DATA, 3, 0x40, sharing=0)
                    if info(lock).attributes & DIRECTORY:
                        raise Failure("source_unavailable")
                    for name in names(folder):
                        if STAGE_NAME.fullmatch(name):
                            with ExitStack() as item:
                                try:
                                    old, _ = child(item, folder, name, root["identity"][0], DELETE | READ_CONTROL)
                                    if owner(permissions(old)) == self.sid:
                                        remove(old)
                                except Failure:
                                    continue
            self.roots[root["rootId"]] = root

    def clean(self):
        now = time.monotonic()
        for key, stage in list(self.stages.items()):
            if stage.expires <= now:
                stage.close(force=True)
            if stage.expires + TTL <= now:
                del self.stages[key]

    def close(self):
        for stage in self.stages.values():
            stage.close(force=True)
        self.locks.close()

    def current_root(self, stack, identifier):
        root = self.roots[identifier]
        if identifier in self.disabled:
            raise Failure("source_unavailable")
        try:
            handle, metadata, chain = root_at(stack, root["path"])
            if chain[-1] != root["identity"]:
                raise Failure("source_unavailable")
        except Failure:
            self.disabled.add(identifier)
            raise Failure("source_unavailable") from None
        return handle, metadata, root

    def descend(self, stack, handle, metadata, root, path, access=0):
        volume = root["identity"][0]
        for index, name in enumerate(path):
            if not metadata.attributes & DIRECTORY:
                raise Failure("invalid_path")
            flags = access if index == len(path) - 1 else 0
            handle, metadata = child(stack, handle, name, volume, flags)
            if root.get("stage") and stable_id(handle, metadata) == root["stage"]:
                raise Failure("invalid_path")
        return handle, metadata

    def endpoint(self, stack, root_handle, metadata, root, path, access=0, optional=False):
        if not path:
            raise Failure("invalid_path")
        parent, parent_info = self.descend(stack, root_handle, metadata, root, path[:-1])
        if not parent_info.attributes & DIRECTORY:
            raise Failure("invalid_path")
        try:
            handle, entry_info = child(stack, parent, path[-1], root["identity"][0], access)
        except Failure as error:
            if optional and error.payload["code"] == "not_found":
                return parent, None, None
            raise
        if root.get("stage") and stable_id(handle, entry_info) == root["stage"]:
            raise Failure("invalid_path")
        return parent, handle, entry_info

    def mutate(self, stack, name, args, home, meta, root):
        if name == "entries.rename":
            _, source, _ = self.endpoint(stack, home, meta, root, args["source"], DELETE)
            destination, occupied, _ = self.endpoint(stack, home, meta, root, args["destination"], optional=True)
            if occupied:
                raise Failure("conflict")
            move(source, destination, args["destination"][-1])
        elif name == "directories.create":
            parent, occupied, _ = self.endpoint(stack, home, meta, root, args["path"], optional=True)
            if occupied:
                raise Failure("conflict")
            native_child(stack, parent, args["path"][-1], disposition=2, options=1)
        elif name in ("directories.delete", "files.delete"):
            _, handle, metadata = self.endpoint(stack, home, meta, root, args["path"], DELETE)
            if bool(metadata.attributes & DIRECTORY) != (name == "directories.delete"):
                raise Failure("conflict")
            # NTFS enforces empty-only directory removal at disposition time.
            remove(handle)
        elif name in ("files.append", "files.writeAt"):
            append = name == "files.append"
            access = FILE_APPEND_DATA if append else FILE_WRITE_DATA
            _, handle, metadata = self.endpoint(stack, home, meta, root, args["path"], access)
            if metadata.attributes & DIRECTORY:
                raise Failure("conflict")
            data = base64.b64decode(args["data"], validate=True)
            offset = size(metadata) if append else int(args["offset"])
            if offset > size(metadata):
                raise Failure("invalid_range")
            if len(data) > CHUNK or offset + len(data) > MAX_OBJECT:
                raise Failure("size_limit")
            if not append:
                checked(seek(handle, offset, None, 0))
            write_complete(handle, data)
        else:
            raise Failure("operation_not_supported")
        return dict(status="accepted")

    def destination(self, stack, home, meta, root, args):
        endpoint = self.endpoint(stack, home, meta, root, args["path"],
                                 FILE_WRITE_DATA | READ_CONTROL, optional=True)
        if endpoint[1] and (args["disposition"] == "create" or endpoint[2].attributes & DIRECTORY):
            raise Failure("conflict")
        return endpoint

    def publish(self, stack, home, meta, root, folder, stage):
        stage.verify(stack, folder)
        parent, target, target_meta = self.destination(stack, home, meta, root, stage.args)
        original = stable_id(target, target_meta) if target else None
        original_parent = stable_id(parent, info(parent))
        prior = permissions(stage.handle)
        changed = False
        try:
            if target:
                changed = True
                copy_publication_permissions(stage.handle, target, self.sid)
            else:
                # A data-free exclusive file lets NTFS apply the parent ACL.
                # This transient name is reserved at every endpoint.
                with ExitStack() as probe_stack:
                    probe, _ = native_child(probe_stack, parent, PROBE_PREFIX + secrets.token_hex(24),
                                            DELETE | READ_CONTROL, 2, 0x1040, internal=True)
                    changed = True
                    copy_publication_permissions(stage.handle, probe, self.sid)
            checked(flush(stage.handle))
            parent, target, target_meta = self.destination(stack, home, meta, root, stage.args)
            if (stable_id(parent, info(parent)) != original_parent
                    or (stable_id(target, target_meta) if target else None) != original):
                raise Failure("source_unavailable")
            stage.verify(stack, folder)
            move(stage.handle, parent, stage.args["path"][-1], stage.args["disposition"] == "replace")
        except Exception:
            if changed:
                try:
                    current = permissions(stage.handle)
                    if (acl_part(current, get_dacl)[1] != acl_part(prior, get_dacl)[1]
                            or protected_dacl(current) != protected_dacl(prior)):
                        install_dacl(stage.handle, prior)
                except Failure:
                    stage.close(force=True)
                    stage.state = "aborted"
            raise
        stage.state = "committed"
        stage.close(delete=False)

    def transfer(self, stack, name, args, home, meta, root, scope, generation):
        folder = stage_directory(stack, home, root, self.sid)
        if name in ("files.create", "files.replace"):
            payload = base64.b64decode(args["data"], validate=True)
            if len(payload) > CHUNK:
                raise Failure("size_limit")
            stage = Stage(folder, {**args, "size": str(len(payload)), "disposition": name.split(".")[1]})
            try:
                write_complete(stage.handle, payload)
                self.publish(stack, home, meta, root, folder, stage)
            finally:
                stage.close(force=True)
            return dict(status="accepted")
        key = (scope, root["rootId"], generation, args["transferId"])
        stage = self.stages.get(key)
        if name == "uploads.begin":
            if stage:
                raise Failure("conflict")
            total = int(args["size"])
            if total > MAX_OBJECT:
                raise Failure("size_limit")
            if len(self.stages) >= 128:
                raise Failure("rate_limited")
            if total + sum(s.total for s in self.stages.values() if s.handle is not None) > QUOTA:
                raise Failure("storage_exhausted")
            self.destination(stack, home, meta, root, args)
            self.stages[key] = Stage(folder, args)
        elif not stage:
            raise Failure("not_found")
        elif stage.expires <= time.monotonic():
            raise Failure("transfer_expired")
        elif name == "uploads.get":
            return stage.status()
        elif stage.state != "staging":
            raise Failure("conflict")
        elif name == "uploads.abort":
            stage.close()
            stage.state = "aborted"
        elif name in ("uploads.prepare", "uploads.commit"):
            if stage.offset != stage.total or stage.digest.hexdigest() != stage.args["sha256"]:
                raise Failure("integrity_mismatch")
            if name == "uploads.prepare":
                stage.verify(stack, folder)
                checked(flush(stage.handle))
                return None
            self.publish(stack, home, meta, root, folder, stage)
        elif name == "uploads.chunk":
            data = base64.b64decode(args["data"], validate=True)
            digest = args["sha256"]
            if len(data) > CHUNK:
                raise Failure("size_limit")
            if hashlib.sha256(data).hexdigest() != digest:
                raise Failure("integrity_mismatch")
            chunk = int(args["offset"]), len(data), digest
            if stage.latest == chunk:
                return stage.status()
            if chunk[0] != stage.offset:
                raise Failure("offset_conflict")
            if stage.offset + len(data) > stage.total:
                raise Failure("size_limit")
            stage.verify(stack, folder)
            checked(seek(stage.handle, stage.offset, None, 0))
            try:
                write_complete(stage.handle, data)
            except RuntimeError:
                if not seek(stage.handle, stage.offset, None, 0) or not truncate(stage.handle):
                    self.stages.pop(key)
                    stage.close(force=True)
                raise
            stage.digest.update(data)
            stage.latest = chunk
            stage.offset += len(data)
            stage.expires = time.monotonic() + TTL
            return stage.status()
        else:
            raise Failure("operation_not_supported")
        return dict(status="accepted", resourceId=args["transferId"])

    def listing(self, handle, metadata, root, scope, args):
        if not metadata.attributes & DIRECTORY:
            raise Failure("conflict")
        path, limit = args["path"], args.get("limit", 100)
        query = hashlib.sha256(json.dumps([scope, root["rootId"], path, stable_id(handle, metadata),
                                           file_time(metadata.modified)]).encode()).hexdigest()
        last = ""
        if "cursor" in args:
            try:
                payload, signature = args["cursor"].split(".")
                if not hmac.compare_digest(signature, hmac.new(self.key, payload.encode(), "sha256").hexdigest()):
                    raise Failure("stale_cursor")
                old_query, last = json.loads(base64.urlsafe_b64decode(payload))
                if old_query != query:
                    raise Failure("stale_cursor")
            except (ValueError, UnicodeError):
                raise Failure("stale_cursor") from None
        selected = []
        complete = True
        for index, name in enumerate(names(handle)):
            if index >= 50000:
                raise Failure("size_limit")
            if name in (".", "..") or is_reserved(name):
                continue
            try:
                with ExitStack() as stack:
                    opened, child_info = child(stack, handle, name, root["identity"][0])
                    if root.get("stage") and stable_id(opened, child_info) == root["stage"]:
                        raise Failure("invalid_path")
                if name > last and (len(selected) <= limit or name < selected[-1][0]):
                    selected.append((name, child_info))
                    selected.sort(key=lambda result: result[0])
                    del selected[limit + 1:]
            except (Failure, UnicodeError):
                complete = False
        if file_time(info(handle).modified) != file_time(metadata.modified):
            raise Failure("stale_cursor" if last else "source_unavailable")
        items, count = [], 0
        for name, child_info in selected[:limit]:
            item = entry([*path, name], child_info, "")
            count += len(json.dumps(item, ensure_ascii=False).encode())
            if count > 900000:
                break
            items.append(item)
        result = dict(items=items, coverage=dict(complete=complete))
        if not complete:
            result["coverage"]["reason"] = "Some entries are unavailable"
        if len(items) < len(selected):
            payload = base64.urlsafe_b64encode(json.dumps([query, items[-1]["name"]]).encode()).decode()
            result["nextCursor"] = payload + "." + hmac.new(self.key, payload.encode(), "sha256").hexdigest()
        return result

    def invoke(self, name, args, root, scope, generation):
        with ExitStack() as stack:
            home, metadata, enrolled = self.current_root(stack, root)
            if name == "inspect-root":
                return None
            if name not in ("entries.list", "entries.get", "content.get"):
                if enrolled["mode"] == "read-only":
                    raise Failure("read_only")
                if name.startswith("uploads.") or name in ("files.create", "files.replace"):
                    if not enrolled.get("stage"):
                        raise Failure("operation_not_supported")
                    return self.transfer(stack, name, args, home, metadata, enrolled, scope, generation)
                return self.mutate(stack, name, args, home, metadata, enrolled)
            access = 0 if name == "entries.get" else FILE_LIST_DIRECTORY
            handle, metadata = self.descend(stack, home, metadata, enrolled, args["path"], access)
            if name == "entries.get":
                return entry(args["path"], metadata, enrolled["name"])
            if name == "entries.list":
                return self.listing(handle, metadata, enrolled, scope, args)
            if metadata.attributes & DIRECTORY:
                raise Failure("conflict")
            if args.get("version"):
                raise Failure("stale_version")
            length, offset = size(metadata), int(args.get("offset", "0"))
            if offset > length:
                raise Failure("invalid_range")
            if "length" not in args and length > CHUNK:
                raise Failure("range_required", size=str(length))
            amount = min(args.get("length", CHUNK), length - offset)
            data = bytearray()
            if amount:
                buffer = C.create_string_buffer(amount)
                checked(seek(handle, offset, None, 0))
                while len(data) < amount:
                    received = W.DWORD()
                    checked(read_file(handle, buffer, amount - len(data), C.byref(received), None))
                    if not received.value:
                        raise Failure("source_unavailable")
                    data.extend(buffer.raw[:received.value])
            if size(info(handle)) != length:
                raise Failure("source_unavailable")
            return dict(size=str(length), offset=str(offset), data=base64.b64encode(data).decode(),
                        byteCount=len(data), eof=offset + len(data) == length)


def serve():
    worker = Worker()
    commands = queue.Queue(maxsize=1)

    def listen():
        while raw := sys.stdin.buffer.readline(1024 * 1024 + 1):
            if len(raw) > 1024 * 1024:
                break
            commands.put(raw)
        commands.put(None)

    threading.Thread(target=listen, daemon=True).start()
    try:
        while True:
            try:
                raw = commands.get(timeout=30)
            except queue.Empty:
                worker.clean()
                continue
            if raw is None:
                break
            try:
                command = json.loads(raw)
                name = command.pop("name")
                value = worker.initialize(**command) if name == "initialize" else worker.invoke(name, **command)
                response = dict(value=value)
            except Failure as error:
                response = dict(error=error.payload)
            except Exception:
                response = dict(error=dict(definitive=False))
            sys.stdout.buffer.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode() + b"\n")
            sys.stdout.buffer.flush()
            worker.clean()
    finally:
        worker.close()


def enroll(path, root_id, mode):
    with ExitStack() as stack:
        path = ntpath.normpath(path)
        handle, _, identity = root_at(stack, path)
        root = dict(path=path, rootId=root_id, name=root_id, mode=mode, identity=identity[-1])
        if mode == "read-write":
            with private_directory_acl(caller_sid()) as descriptor:
                folder, _ = native_child(stack, handle, RESERVED, READ_CONTROL,
                                         2, 1, security=descriptor, internal=True)
                root["stage"] = stable_id(folder, info(folder))
        return root


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "serve":
        serve()
    elif len(sys.argv) == 5 and sys.argv[1] == "enroll" and sys.argv[4] in ("read-only", "read-write"):
        print(json.dumps(enroll(*sys.argv[2:])))
    else:
        sys.exit("usage: windows_helper.py enroll ABSOLUTE_PATH ROOT_ID read-only|read-write")
