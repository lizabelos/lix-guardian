# -*- coding: utf-8 -*-
"""Single-instance locking and zero-touch Linux /proc/locks inspection."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Optional, Sequence

if os.name == "posix":
    import fcntl
else:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

logger = logging.getLogger("guardian.lock")


class SingleInstanceLock:
    """Non-blocking POSIX flock preventing concurrent mutating Guardian runs."""

    def __init__(self, lock_path: Path) -> None:
        self.lock_path = lock_path
        self._fd: Optional[int] = None

    def acquire(self) -> bool:
        if os.name != "posix" or fcntl is None:
            return True
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.lock_path), os.O_RDWR | os.O_CREAT, 0o644)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                os.ftruncate(fd, 0)
                os.write(fd, f"{os.getpid()}\n".encode("ascii"))
            except OSError:
                pass
            self._fd = fd
            return True
        except OSError:
            os.close(fd)
            return False

    def release(self) -> None:
        if self._fd is not None:
            fd = self._fd
            self._fd = None
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass

    def __enter__(self) -> "SingleInstanceLock":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.release()


def detect_linux_file_lock_holder(
    lock_paths: Sequence[Path],
    proc_locks_path: Path = Path("/proc/locks"),
) -> Optional[str]:
    """
    Inspect /proc/locks without opening or touching the target lock files
    (avoiding accidental POSIX fcntl close-drops-lock hazards).
    Returns a human-readable description of the holding process or None.
    """
    if os.name != "posix" or not proc_locks_path.exists():
        return None

    targets: dict[tuple[int, int, int], Path] = {}
    for p in lock_paths:
        try:
            if p.exists():
                st = p.stat()
                targets[(os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)] = p
        except OSError:
            continue

    if not targets:
        return None

    try:
        lines = proc_locks_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return None

    my_pid = os.getpid()
    for line in lines:
        parts = line.split()
        # Format: "1: POSIX  ADVISORY  WRITE 12345 fd:01:67890 0 EOF"
        if len(parts) < 6:
            continue
        pid_str = parts[4]
        if not pid_str.isdigit():
            continue
        pid = int(pid_str)
        if pid == my_pid:
            continue

        dev_ino = parts[5].split(":")
        if len(dev_ino) != 3:
            continue
        try:
            key = (int(dev_ino[0], 16), int(dev_ino[1], 16), int(dev_ino[2]))
        except ValueError:
            continue

        matched_path = targets.get(key)
        if matched_path is not None:
            comm = "unknown"
            comm_path = Path(f"/proc/{pid}/comm")
            try:
                if comm_path.exists():
                    comm = comm_path.read_text(encoding="utf-8", errors="ignore").strip() or "unknown"
            except OSError:
                pass
            return f"PID {pid} ({comm}) sur {matched_path}"

    return None
