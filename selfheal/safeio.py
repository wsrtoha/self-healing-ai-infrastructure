"""Bounded read of one regular file. Used for the policy file and telemetry input files.

The file is opened without following a final symlink and without blocking (so a FIFO with no writer
cannot hang the reader); the opened descriptor must be a regular file; at most `max_bytes` are read.
Every failure is reported as ReadRefused with a short code, never as a raw OSError:
    NOT_FOUND, SYMLINK, NOT_REGULAR (directory, FIFO, socket, device), OVERSIZE, UNREADABLE.
This is graceful handling of damaged storage, not a sandbox: checks are made on the opened descriptor,
but a process that can write to the directory can still replace entries between calls.
"""
import errno
import os
import stat


class ReadRefused(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def read_regular(path, max_bytes: int) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise ReadRefused("NOT_FOUND")
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise ReadRefused("SYMLINK")
        if e.errno in (errno.ENXIO, errno.ENOTDIR, errno.EISDIR):
            raise ReadRefused("NOT_REGULAR", errno.errorcode.get(e.errno, ""))
        raise ReadRefused("UNREADABLE", errno.errorcode.get(e.errno, str(e.errno)))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ReadRefused("NOT_REGULAR")
        if st.st_size > max_bytes:
            raise ReadRefused("OVERSIZE")
        chunks, total = [], 0
        while total <= max_bytes:
            chunk = os.read(fd, max_bytes + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise ReadRefused("OVERSIZE")
        return b"".join(chunks)
    except OSError as e:
        raise ReadRefused("UNREADABLE", errno.errorcode.get(e.errno, str(e.errno)))
    finally:
        os.close(fd)
