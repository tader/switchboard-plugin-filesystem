"""Private, serial descriptor-relative filesystem worker and host enrollment CLI."""

import base64
import ctypes
import errno
import fcntl
import hashlib
import hmac
import json
import os
import platform
import re
import secrets
import stat
import struct
import sys
import time
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone

CHUNK = 512 * 1024
MAX_OBJECT = 8 * 1024**3
QUOTA = 16 * 1024**3
TTL = 1800
STAGING = ".switchboard-staging"
STAGE_NAME = re.compile(r"stage-[0-9a-f]{48}\Z")
DIR = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_RDONLY
LIBC = ctypes.CDLL(None, use_errno=True)
LINUX = sys.platform == "linux"
DARWIN = sys.platform == "darwin"


class Rejection(Exception):
    def __init__(self, code, **extra):
        self.payload = dict(code=code, definitive=True, **extra)


def fail(code, **extra):
    raise Rejection(code, **extra)


def identity(st):
    return [str(st.st_dev), str(st.st_ino)]


def native_result(result):
    if result < 0:
        raise OSError(ctypes.get_errno(), "native operation failed")
    return result


class OpenHow(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in ("flags", "mode", "resolve")]


class DarwinStatFs(ctypes.Structure):
    """Darwin statfs layout with 64-bit inode counts."""
    _fields_ = [
        ("block_size", ctypes.c_uint32), ("io_size", ctypes.c_int32),
        ("counts", ctypes.c_uint64 * 5), ("fsid", ctypes.c_int32 * 2),
        ("mount_flags", ctypes.c_uint32 * 4), ("type", ctypes.c_char * 16),
        ("mounted_on", ctypes.c_char * 1024), ("mounted_from", ctypes.c_char * 1024),
        ("reserved", ctypes.c_uint32 * 8),
    ]


def darwin_mount(fd):
    buffer = DarwinStatFs()
    if platform.machine() == "x86_64":
        fstatfs = getattr(LIBC, "fstatfs$INODE64", None) or getattr(LIBC, "fstatfs64", None)
        if fstatfs is None:
            fail("operation_not_supported")
    else:
        fstatfs = LIBC.fstatfs
    native_result(fstatfs(fd, ctypes.byref(buffer)))
    return buffer.type, tuple(buffer.fsid), buffer.mounted_on, buffer.mounted_from


def child_open(parent, name, flags):
    encoded = os.fsencode(name)
    if LINUX:
        # x86_64 and aarch64 share the openat2 syscall number.
        if platform.machine() not in ("x86_64", "aarch64"):
            fail("operation_not_supported")
        how = OpenHow(flags | os.O_CLOEXEC, 0, 0x01 | 0x02 | 0x04 | 0x08)
        return native_result(LIBC.syscall(437, parent, encoded, ctypes.byref(how), ctypes.sizeof(how)))
    if DARWIN:
        fd = os.open(encoded, flags | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            if darwin_mount(fd) != darwin_mount(parent):
                fail("invalid_path")
            return fd
        except BaseException:
            os.close(fd)
            raise
    fail("operation_not_supported")


def exclusive_move(src, name, dst, leaf):
    if LINUX:
        native_result(LIBC.renameat2(src, os.fsencode(name), dst, os.fsencode(leaf), 1))
    elif DARWIN:
        native_result(LIBC.renameatx_np(src, os.fsencode(name), dst, os.fsencode(leaf), 4))
    else:
        fail("operation_not_supported")


def validate_segment(name):
    if (not name or name in (".", "..") or len(name.encode("utf-8")) > 255
            or name.casefold() == STAGING
            or any(c in "/\\:" or ord(c) < 32 for c in name)):
        fail("invalid_path")


def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def error_code(error):
    return {
        errno.ENOENT: "not_found", errno.ENOTDIR: "invalid_path", errno.ELOOP: "invalid_path",
        errno.EXDEV: "invalid_path", errno.ENAMETOOLONG: "invalid_path",
        errno.EEXIST: "conflict", errno.EISDIR: "conflict", errno.EINVAL: "conflict",
        errno.ENOTEMPTY: "directory_not_empty", errno.EACCES: "permission_denied",
        errno.EPERM: "permission_denied", errno.EROFS: "read_only",
        errno.ENOSPC: "storage_exhausted", errno.EDQUOT: "storage_exhausted",
        errno.EFBIG: "size_limit", errno.ENOSYS: "operation_not_supported",
        errno.ENOTSUP: "operation_not_supported",
    }.get(error.errno)


def write_all(fd, data, offset=None):
    data = memoryview(data)
    while data:
        count = os.write(fd, data) if offset is None else os.pwrite(fd, data, offset)
        if count == 0:
            raise OSError(errno.EIO, "short write")
        if offset is not None:
            offset += count
        data = data[count:]


def root_identity(fd):
    result = identity(os.fstat(fd))
    if LINUX:
        # Linux statx UAPI is a 256-byte record. stx_btime starts at byte 80.
        record = ctypes.create_string_buffer(256)
        native_result(LIBC.statx(fd, b"", 0x1000, 0x800, ctypes.byref(record)))
        mask = struct.unpack_from("=I", record)[0]
        if not mask & 0x800:
            fail("operation_not_supported")
        seconds, nanos = struct.unpack_from("=qI", record, 80)
        result.append(str(seconds * 1000000000 + nanos))
    return result


def mount_root(fd):
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
        mount = next(line.split()[1] for line in info if line.startswith("mnt_id:"))
    with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as mounts:
        return next(line.split()[3] for line in mounts if line.split()[0] == mount)


def root_open(path):
    if os.path.realpath(path) != path:
        fail("source_unavailable")
    fd = os.open(path, DIR)
    try:
        # Subtree bind mounts obscure physical ancestry. Whole mounts still
        # share device/inode identities with other views of the filesystem.
        if LINUX and mount_root(fd) != "/":
            fail("operation_not_supported")
        if DARWIN and darwin_mount(fd)[0] != b"apfs":
            fail("operation_not_supported")
        return fd
    except BaseException:
        os.close(fd)
        raise


def enroll(path, root_id, mode):
    path = os.path.realpath(path)
    with ExitStack() as stack:
        root = root_open(path)
        stack.callback(os.close, root)
        probe = child_open(root, ".", DIR)
        os.close(probe)
        result = dict(rootId=root_id, name=root_id, path=path, mode=mode, identity=root_identity(root))
        if mode == "read-write":
            if DARWIN:
                darwin_simple_permissions(root)
            os.mkdir(STAGING, 0o700, dir_fd=root)
            stage = child_open(root, STAGING, DIR)
            stack.callback(os.close, stage)
            result["stage"] = root_identity(stage)
        return result


class Stage:
    def __init__(self, folder, args):
        self.folder = folder
        self.args = args
        self.total = int(args["size"])
        self.name = "stage-" + secrets.token_hex(24)
        self.fd = os.open(self.name, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC, 0o600, dir_fd=folder)
        self.identity = identity(os.fstat(self.fd))
        self.offset = 0
        self.digest = hashlib.sha256()
        self.latest = None
        self.expires = time.monotonic() + TTL
        self.state = "staging"

    def status(self):
        return dict(transferId=self.args["transferId"], state=self.state, nextOffset=str(self.offset),
                    chunkBytes=CHUNK, expiresAt=utc(time.time() + self.expires - time.monotonic()))

    def verify(self):
        current = os.stat(self.name, dir_fd=self.folder, follow_symlinks=False)
        if (identity(current) != self.identity or current.st_nlink != 1
                or not stat.S_ISREG(current.st_mode)):
            fail("source_unavailable")

    def close(self, remove=True, force=False):
        if self.fd is None:
            return
        try:
            if remove:
                self.verify()
                os.unlink(self.name, dir_fd=self.folder)
        except (OSError, Rejection):
            if not force:
                raise
        os.close(self.fd)
        self.fd = None


def posix_acl(fd, attr):
    try:
        return os.getxattr(fd, attr)
    except OSError as error:
        if error.errno in (errno.ENODATA, errno.ENOTSUP):
            return None
        raise


def set_posix_acl(fd, acl):
    attr = "system.posix_acl_access"
    if acl is not None:
        os.setxattr(fd, attr, acl)
        return
    if posix_acl(fd, attr) is not None:
        os.removexattr(fd, attr)


def inherited_linux_acl(parent):
    acl = posix_acl(parent, "system.posix_acl_default")
    if acl is None:
        return None
    # A default POSIX ACL is filtered by the requested creation mode (0666).
    # Execute bits on named entries are limited through the group mask.
    result = bytearray(acl)
    for position in range(4, len(result), 8):
        tag, permissions = struct.unpack_from("<HH", result, position)
        if tag in (1, 4, 16, 32):
            struct.pack_into("<H", result, position + 2, permissions & 6)
    return bytes(result)


def darwin_simple_permissions(fd):
    # Reject extended ACLs until their inheritance is qualified for staged
    # publication. Mode bits alone do not describe access on those folders.
    LIBC.acl_get_fd_np.restype = ctypes.c_void_p
    acl = LIBC.acl_get_fd_np(fd, 0x100)
    if not acl:
        if ctypes.get_errno() == errno.ENOENT:
            return
        native_result(-1)
    LIBC.acl_free(ctypes.c_void_p(acl))
    fail("operation_not_supported")


class Worker:
    def __init__(self):
        self.roots = {}
        self.folders = {}
        self.anchors = {}
        self.stages = {}
        self.disabled = set()
        self.cursor_key = secrets.token_bytes(32)

    def initialize(self, roots):
        self.roots = {item["rootId"]: item for item in roots}
        ids = {tuple(root["identity"][:2]) for root in roots}
        if len(ids) != len(roots):
            fail("conflict")
        for root in roots:
            path = root["path"]
            for other in roots:
                if root is not other and os.path.commonpath([path, other["path"]]) in (path, other["path"]):
                    fail("conflict")
            for ancestor in ancestors(path):
                if tuple(identity(os.stat(ancestor))) in ids:
                    fail("conflict")
            with self.root(root["rootId"]) as fd:
                self.anchors[root["rootId"]] = os.dup(fd)
                if root["mode"] != "read-write":
                    continue
                stage = child_open(fd, STAGING, DIR)
                try:
                    info = os.fstat(stage)
                    if (root_identity(stage) != root.get("stage") or info.st_uid != os.geteuid()
                            or stat.S_IMODE(info.st_mode) != 0o700):
                        fail("source_unavailable")
                    if DARWIN:
                        darwin_simple_permissions(stage)
                    fcntl.flock(stage, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    with os.scandir(stage) as entries:
                        for entry in entries:
                            info = entry.stat(follow_symlinks=False)
                            if (STAGE_NAME.fullmatch(entry.name) and stat.S_ISREG(info.st_mode)
                                    and info.st_uid == os.geteuid() and info.st_nlink == 1):
                                os.unlink(entry.name, dir_fd=stage)
                    self.folders[root["rootId"]] = stage
                except BaseException:
                    os.close(stage)
                    raise

    @contextmanager
    def root(self, identifier):
        if identifier in self.disabled:
            fail("source_unavailable")
        root = self.roots[identifier]
        try:
            fd = root_open(root["path"])
        except (OSError, Rejection):
            self.disabled.add(identifier)
            fail("source_unavailable")
        try:
            if root_identity(fd) != root["identity"]:
                self.disabled.add(identifier)
                fail("source_unavailable")
            if identifier in self.folders:
                try:
                    probe = child_open(fd, STAGING, DIR)
                except (OSError, Rejection):
                    self.disabled.add(identifier)
                    fail("source_unavailable")
                try:
                    info = os.fstat(probe)
                    if (root_identity(probe) != root["stage"] or info.st_uid != os.geteuid()
                            or stat.S_IMODE(info.st_mode) != 0o700):
                        self.disabled.add(identifier)
                        fail("source_unavailable")
                finally:
                    os.close(probe)
            yield fd
        finally:
            os.close(fd)

    def admit(self, info):
        if any(identity(info) == root["stage"][:2] for root in self.roots.values() if "stage" in root):
            fail("invalid_path")
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            fail("invalid_path")
        if stat.S_ISREG(info.st_mode) and info.st_nlink != 1:
            fail("invalid_path")
        return info

    def open(self, stack, parent, name, flags, expected=None):
        fd = child_open(parent, name, flags)
        stack.callback(os.close, fd)
        info = self.admit(os.fstat(fd))
        if expected is not None and identity(info) != identity(expected):
            fail("source_unavailable")
        return fd, info

    def inspect(self, stack, directory, name):
        validate_segment(name)
        if LINUX:
            return self.open(stack, directory, name, os.O_PATH | os.O_NOFOLLOW)[1]
        info = self.admit(os.stat(name, dir_fd=directory, follow_symlinks=False))
        return self.open(stack, directory, name, DIR if stat.S_ISDIR(info.st_mode)
                         else os.O_RDONLY | os.O_NONBLOCK, info)[1]

    def parent(self, stack, root, path):
        if not path:
            fail("invalid_path")
        for name in path[:-1]:
            validate_segment(name)
            root, _ = self.open(stack, root, name, DIR)
        validate_segment(path[-1])
        return root, path[-1]

    def endpoint(self, stack, root, path, optional=False):
        directory, leaf = self.parent(stack, root, path)
        try:
            info = self.inspect(stack, directory, leaf)
        except FileNotFoundError:
            if not optional:
                raise
            info = None
        return directory, leaf, info

    def destination(self, stack, root, path, disposition):
        directory, leaf, info = self.endpoint(stack, root, path, optional=True)
        if info and (disposition == "create" or not stat.S_ISREG(info.st_mode)):
            fail("conflict")
        return directory, leaf, info

    @staticmethod
    def entry(path, info, root_name):
        result = dict(path=path, name=path[-1] if path else root_name,
                      kind="directory" if stat.S_ISDIR(info.st_mode) else "file",
                      modifiedAt=utc(info.st_mtime))
        if result["kind"] == "file":
            result["size"] = str(info.st_size)
        return result

    def listing(self, stack, root, root_id, args, scope):
        path = args["path"]
        if path:
            directory, leaf = self.parent(stack, root, path)
            root, _ = self.open(stack, directory, leaf, DIR)
        before = os.fstat(root)
        query = hashlib.sha256(json.dumps([scope, root_id, path, identity(before),
                                           before.st_mtime_ns, before.st_ctime_ns]).encode()).hexdigest()
        last = ""
        if "cursor" in args:
            try:
                payload, mac = args["cursor"].split(".")
                signature = hmac.new(self.cursor_key, payload.encode(), "sha256").hexdigest()
                if not hmac.compare_digest(mac, signature):
                    fail("stale_cursor")
                old_query, last = json.loads(base64.urlsafe_b64decode(payload))
                if old_query != query:
                    fail("stale_cursor")
            except (ValueError, UnicodeError):
                fail("stale_cursor")
        limit = args.get("limit", 100)
        # Bound both inspection work and memory per call. Keep only the next page.
        selected = []
        restricted = False
        with os.scandir(root) as entries:
            for index, entry in enumerate(entries):
                if index >= 50000:
                    fail("size_limit")
                name = entry.name
                if name.casefold() == STAGING:
                    continue
                try:
                    with ExitStack() as item:
                        info = self.inspect(item, root, name)
                    if name > last and (len(selected) <= limit or name < selected[-1][0]):
                        selected.append((name, info))
                        selected.sort(key=lambda result: result[0])
                        del selected[limit + 1:]
                except (Rejection, UnicodeError):
                    restricted = True
                except OSError as error:
                    if error_code(error) not in ("not_found", "invalid_path", "permission_denied"):
                        raise
                    restricted = True
        after = os.fstat(root)
        if (before.st_mtime_ns, before.st_ctime_ns) != (after.st_mtime_ns, after.st_ctime_ns):
            fail("stale_cursor" if last else "source_unavailable")
        items, remaining, size = [], len(selected), 0
        for name, info in selected[:limit]:
            item = self.entry([*path, name], info, "")
            size += len(json.dumps(item, ensure_ascii=False).encode())
            if size > 900000:
                break
            items.append(item)
        result = dict(items=items, coverage=dict(complete=not restricted))
        if restricted:
            result["coverage"]["reason"] = "Some entries are unavailable"
        if len(items) < remaining:
            payload = base64.urlsafe_b64encode(json.dumps([query, items[-1]["name"]]).encode()).decode()
            result["nextCursor"] = payload + "." + hmac.new(self.cursor_key, payload.encode(), "sha256").hexdigest()
        return result

    def read(self, stack, root, args):
        parent, name, old = self.endpoint(stack, root, args["path"])
        if not stat.S_ISREG(old.st_mode):
            fail("conflict")
        fd, info = self.open(stack, parent, name, os.O_RDONLY | os.O_NONBLOCK, old)
        if args.get("version"):
            fail("stale_version")
        size = info.st_size
        offset = int(args.get("offset", "0"))
        if offset > size:
            fail("invalid_range")
        if "length" not in args and size > CHUNK:
            fail("range_required", size=str(size))
        amount = min(args.get("length", CHUNK), size - offset)
        data = bytearray()
        while len(data) < amount:
            chunk = os.pread(fd, amount - len(data), offset + len(data))
            if not chunk:
                fail("source_unavailable")
            data.extend(chunk)
        if os.fstat(fd).st_size != size:
            fail("source_unavailable")
        return dict(size=str(size), offset=str(offset), data=base64.b64encode(data).decode(),
                    byteCount=len(data), eof=offset + len(data) == size)

    def publish(self, stack, root, stage):
        stage.verify()
        args = stage.args
        parent, leaf, old = self.destination(stack, root, args["path"], args["disposition"])
        if old:
            original, info = self.open(stack, parent, leaf, os.O_WRONLY | os.O_NONBLOCK, old)
            if info.st_uid != os.geteuid():
                fail("permission_denied")
            os.fchown(stage.fd, info.st_uid, info.st_gid)
            os.fchmod(stage.fd, stat.S_IMODE(info.st_mode) & 0o777)
            if LINUX:
                set_posix_acl(stage.fd, posix_acl(original, "system.posix_acl_access"))
            elif DARWIN:
                darwin_simple_permissions(original)
        else:
            parent_info = os.fstat(parent)
            group = parent_info.st_gid if parent_info.st_mode & stat.S_ISGID or DARWIN else os.getegid()
            os.fchown(stage.fd, -1, group)
            acl = inherited_linux_acl(parent) if LINUX else None
            if DARWIN:
                darwin_simple_permissions(parent)
            if acl is None:
                os.fchmod(stage.fd, 0o666 & ~UMASK)
            if LINUX:
                set_posix_acl(stage.fd, acl)
        os.fsync(stage.fd)
        # Revalidate after filesystem work and immediately before publication.
        checked_parent, checked_leaf, checked = self.destination(stack, root, args["path"], args["disposition"])
        if (identity(os.fstat(parent)) != identity(os.fstat(checked_parent))
                or (identity(old) if old else None) != (identity(checked) if checked else None)):
            fail("source_unavailable")
        stage.verify()
        if args["disposition"] == "create":
            exclusive_move(stage.folder, stage.name, checked_parent, checked_leaf)
        else:
            os.rename(stage.name, checked_leaf, src_dir_fd=stage.folder, dst_dir_fd=checked_parent)
        stage.state = "committed"
        stage.close(remove=False)
        try:
            os.fsync(checked_parent)
            os.fsync(stage.folder)
        except OSError as error:
            raise RuntimeError("publication completed before durability check failed") from error

    def clean(self):
        for key, stage in list(self.stages.items()):
            now = time.monotonic()
            if stage.expires <= now:
                stage.close(force=True)
            if stage.expires + TTL <= now:
                del self.stages[key]

    def upload(self, stack, root, name, args, key, folder):
        stage = self.stages.get(key)
        if name == "uploads.begin":
            if stage:
                fail("conflict")
            size = int(args["size"])
            if size > MAX_OBJECT:
                fail("size_limit")
            if len(self.stages) >= 128:
                fail("rate_limited")
            if size + sum(s.total for s in self.stages.values() if s.fd is not None) > QUOTA:
                fail("storage_exhausted")
            self.destination(stack, root, args["path"], args["disposition"])
            self.stages[key] = Stage(folder, args)
            return dict(status="accepted", resourceId=args["transferId"])
        if not stage:
            fail("not_found")
        if stage.expires <= time.monotonic():
            fail("transfer_expired")
        if name == "uploads.get":
            return stage.status()
        if stage.state != "staging":
            fail("conflict")
        if name == "uploads.abort":
            stage.close()
            stage.state = "aborted"
        elif name in ("uploads.prepare", "uploads.commit"):
            if stage.offset != stage.total or stage.digest.hexdigest() != stage.args["sha256"]:
                fail("integrity_mismatch")
            if name == "uploads.prepare":
                stage.verify()
                os.fsync(stage.fd)
                return None
            self.publish(stack, root, stage)
        else:
            data = base64.b64decode(args["data"], validate=True)
            if len(data) > CHUNK:
                fail("size_limit")
            digest = args["sha256"]
            if hashlib.sha256(data).hexdigest() != digest:
                fail("integrity_mismatch")
            chunk = int(args["offset"]), len(data), digest
            if stage.latest == chunk:
                return stage.status()
            if chunk[0] != stage.offset:
                fail("offset_conflict")
            if stage.offset + len(data) > stage.total:
                fail("size_limit")
            stage.verify()
            try:
                write_all(stage.fd, data, stage.offset)
            except OSError:
                try:
                    os.ftruncate(stage.fd, stage.offset)
                except OSError:
                    self.stages.pop(key)
                    stage.close(force=True)
                    raise RuntimeError("staging was invalidated after an incomplete write")
                raise
            stage.digest.update(data)
            stage.latest = chunk
            stage.offset += len(data)
            stage.expires = time.monotonic() + TTL
            return stage.status()
        return dict(status="accepted", resourceId=args["transferId"])

    def invoke(self, name, args, root_id, scope, generation):
        with self.root(root_id) as root, ExitStack() as stack:
            if name == "entries.list":
                return self.listing(stack, root, root_id, args, scope)
            if name == "entries.get":
                path = args["path"]
                info = self.endpoint(stack, root, path)[2] if path else os.fstat(root)
                return self.entry(path, info, self.roots[root_id]["name"])
            if name == "content.get":
                return self.read(stack, root, args)
            folder = self.folders.get(root_id)
            if folder is None:
                fail("read_only")
            if name.startswith("uploads."):
                key = (scope, root_id, generation, args["transferId"])
                return self.upload(stack, root, name, args, key, folder)
            if name == "entries.rename":
                src, old, _ = self.endpoint(stack, root, args["source"])
                dst, new, info = self.endpoint(stack, root, args["destination"], optional=True)
                if info:
                    fail("conflict")
                exclusive_move(src, old, dst, new)
            elif name == "directories.create":
                directory, leaf, info = self.endpoint(stack, root, args["path"], optional=True)
                if info:
                    fail("conflict")
                os.mkdir(leaf, dir_fd=directory)
            elif name.endswith(".delete"):
                directory, leaf, info = self.endpoint(stack, root, args["path"])
                is_directory = name == "directories.delete"
                if stat.S_ISDIR(info.st_mode) != is_directory:
                    fail("conflict")
                (os.rmdir if is_directory else os.unlink)(leaf, dir_fd=directory)
            elif name in ("files.create", "files.replace"):
                data = base64.b64decode(args["data"], validate=True)
                if len(data) > CHUNK:
                    fail("size_limit")
                stage = Stage(folder, {**args, "size": str(len(data)), "disposition": name.split(".")[1]})
                try:
                    write_all(stage.fd, data)
                    self.publish(stack, root, stage)
                finally:
                    stage.close(force=True)
            elif name in ("files.append", "files.writeAt"):
                directory, leaf, old = self.endpoint(stack, root, args["path"])
                if not stat.S_ISREG(old.st_mode):
                    fail("conflict")
                append = name == "files.append"
                fd, info = self.open(stack, directory, leaf, os.O_WRONLY | os.O_NONBLOCK
                                     | (os.O_APPEND if append else 0), old)
                data = base64.b64decode(args["data"], validate=True)
                offset = info.st_size if append else int(args["offset"])
                if offset > info.st_size:
                    fail("invalid_range")
                if offset + len(data) > MAX_OBJECT or len(data) > CHUNK:
                    fail("size_limit")
                try:
                    write_all(fd, data, None if append else offset)
                except OSError as error:
                    raise RuntimeError("in-place write may have partially completed") from error
            else:
                fail("operation_not_supported")
            return dict(status="accepted")

    def close(self):
        for stage in self.stages.values():
            stage.close(force=True)
        for fd in [*self.folders.values(), *self.anchors.values()]:
            os.close(fd)


def ancestors(path):
    while path != os.path.dirname(path):
        path = os.path.dirname(path)
        yield path


def serve():
    import select

    worker = Worker()
    try:
        # read1 avoids retaining a second command in a buffered readline while
        # waiting for stdin readiness. The parent sends one command at a time.
        pending = bytearray()
        while True:
            if not select.select([sys.stdin.buffer], [], [], 30)[0]:
                worker.clean()
                continue
            chunk = sys.stdin.buffer.read1(65536)
            if not chunk:
                break
            pending.extend(chunk)
            if len(pending) > 1024 * 1024:
                break
            if not pending.endswith(b"\n"):
                continue
            try:
                command = json.loads(pending)
                name = command.pop("name")
                if name == "initialize":
                    result = worker.initialize(**command)
                else:
                    command["root_id"] = command.pop("root")
                    result = worker.invoke(name, **command)
                response = dict(value=result)
            except Rejection as error:
                response = dict(error=error.payload)
            except OSError as error:
                code = error_code(error)
                response = dict(error=dict(code=code, definitive=bool(code)))
            except Exception:
                response = dict(error=dict(definitive=False))
            pending.clear()
            print(json.dumps(response, ensure_ascii=False, separators=(",", ":")), flush=True)
            worker.clean()
    finally:
        worker.close()


UMASK = os.umask(0o077)
os.umask(UMASK)

if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "serve":
        serve()
    elif len(sys.argv) == 5 and sys.argv[1] == "enroll" and sys.argv[4] in ("read-write", "read-only"):
        print(json.dumps(enroll(*sys.argv[2:])))
    else:
        sys.exit("usage: helper.py enroll ABSOLUTE_PATH ROOT_ID read-write|read-only")
