# -*- coding: utf-8 -*-
"""Transactional configuration writes with pre-reload validation and automatic rollback."""

from __future__ import annotations

import datetime
import difflib
import logging
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

logger = logging.getLogger("guardian.transaction")

ValidateFn = Callable[[], Tuple[bool, str]]
ReloadFn = Callable[[], Tuple[bool, str]]
HookFn = Callable[[], None]


def atomic_write_bytes(path: Path, data: bytes, mode: int = 0o644) -> None:
    """Atomically write bytes to *path* using a temp file in the same directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = f".{path.name}.guardian.tmp.{os.getpid()}"
    tmp_path = path.parent / tmp_name
    try:
        fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(str(tmp_path), mode)
        os.replace(str(tmp_path), str(path))
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def atomic_write_text(path: Path, text: str, mode: int = 0o644) -> None:
    """Atomically write UTF-8 text to *path*."""
    atomic_write_bytes(path, text.encode("utf-8"), mode=mode)


@dataclass
class FileSnapshot:
    """Original state of a file prior to transaction application."""

    path: Path
    existed: bool
    content: Optional[bytes] = None
    mode: Optional[int] = None


@dataclass
class HookAction:
    """Reversible side-effect hook (e.g. a2enconf, symlink or module toggle)."""

    apply_fn: HookFn
    rollback_fn: HookFn
    description: str


@dataclass
class TransactionOutcome:
    """Result of committing a ConfigTransaction."""

    service_name: str
    changed: bool = False
    rolled_back: bool = False
    error: str = ""
    diffs: Dict[str, str] = field(default_factory=dict)
    applied_hooks: List[str] = field(default_factory=list)


class ConfigTransaction:
    """Stages configuration file changes and commits them with validation and rollback."""

    def __init__(
        self,
        service_name: str,
        validate_fn: Optional[ValidateFn] = None,
        reload_fn: Optional[ReloadFn] = None,
        backup_root: Optional[Path] = None,
        dry_run: bool = False,
    ) -> None:
        self.service_name = service_name
        self.validate_fn = validate_fn
        self.reload_fn = reload_fn
        self.backup_root = backup_root
        self.dry_run = dry_run

        self._staged_writes: Dict[Path, Tuple[bytes, int]] = {}
        self._staged_deletes: List[Path] = []
        self._staged_hooks: List[HookAction] = []
        self._diffs: Dict[str, str] = {}
        self._snapshots: List[FileSnapshot] = []
        self._executed_hooks: List[HookAction] = []

    def stage_write(self, path: Path, content: str, mode: int = 0o644) -> bool:
        """Stage a file write if content differs from current disk state. Returns True if changed."""
        new_bytes = content.encode("utf-8")
        old_text = ""
        existed = path.exists()
        if existed:
            try:
                old_bytes = path.read_bytes()
                if old_bytes == new_bytes:
                    return False
                old_text = old_bytes.decode("utf-8", errors="replace")
            except OSError:
                pass

        diff = "".join(
            difflib.unified_diff(
                old_text.splitlines(keepends=True),
                content.splitlines(keepends=True),
                fromfile=f"a/{path}",
                tofile=f"b/{path}",
            )
        )
        self._staged_writes[path] = (new_bytes, mode)
        self._diffs[str(path)] = diff or f"(create/update {path})"
        return True

    def stage_delete(self, path: Path) -> bool:
        """Stage deletion of *path* if it currently exists."""
        if not path.exists() and not path.is_symlink():
            return False
        if path not in self._staged_deletes:
            self._staged_deletes.append(path)
            self._diffs[str(path)] = f"--- a/{path}\n+++ /dev/null\n(delete)"
        return True

    def stage_hook(self, apply_fn: HookFn, rollback_fn: HookFn, description: str) -> None:
        """Stage a reversible hook action."""
        self._staged_hooks.append(HookAction(apply_fn=apply_fn, rollback_fn=rollback_fn, description=description))

    @property
    def has_changes(self) -> bool:
        return bool(self._staged_writes or self._staged_deletes or self._staged_hooks)

    def _capture_snapshots(self) -> None:
        targets: List[Path] = list(self._staged_writes.keys()) + list(self._staged_deletes)
        seen = set()
        backup_dir: Optional[Path] = None
        if self.backup_root is not None:
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
            backup_dir = self.backup_root / f"{ts}_{self.service_name}"

        for target in targets:
            if target in seen:
                continue
            seen.add(target)
            if target.exists():
                try:
                    data = target.read_bytes()
                    mode = target.stat().st_mode & 0o777
                    self._snapshots.append(FileSnapshot(path=target, existed=True, content=data, mode=mode))
                    if backup_dir is not None:
                        try:
                            rel = str(target).lstrip("/\\").replace(":", "")
                            dst = backup_dir / rel
                            dst.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copy2(str(target), str(dst))
                        except OSError:
                            pass
                except OSError:
                    self._snapshots.append(FileSnapshot(path=target, existed=False))
            else:
                self._snapshots.append(FileSnapshot(path=target, existed=False))

    def _rollback(self) -> None:
        for hook in reversed(self._executed_hooks):
            try:
                hook.rollback_fn()
            except Exception as exc:
                logger.error("Rollback hook failed (%s): %s", hook.description, exc)

        for snap in reversed(self._snapshots):
            try:
                if snap.existed and snap.content is not None:
                    atomic_write_bytes(snap.path, snap.content, mode=snap.mode or 0o644)
                elif not snap.existed and (snap.path.exists() or snap.path.is_symlink()):
                    snap.path.unlink()
            except Exception as exc:
                logger.error("Rollback file restore failed for %s: %s", snap.path, exc)

    def commit(self) -> TransactionOutcome:
        """Apply staged changes, validate, reload, and automatically rollback on failure."""
        if not self.has_changes:
            logger.debug("[%s] Aucun changement de configuration a appliquer.", self.service_name)
            return TransactionOutcome(service_name=self.service_name, changed=False)

        if self.dry_run:
            for path_str, diff in self._diffs.items():
                logger.info("[DRY-RUN] [%s] Modification prevue sur %s:\n%s", self.service_name, path_str, diff)
            for hook in self._staged_hooks:
                logger.info("[DRY-RUN] [%s] Hook prevu : %s", self.service_name, hook.description)
            return TransactionOutcome(
                service_name=self.service_name,
                changed=True,
                diffs=dict(self._diffs),
                applied_hooks=[h.description for h in self._staged_hooks],
            )

        self._capture_snapshots()
        applied_descriptions: List[str] = []

        try:
            for path, (data, mode) in self._staged_writes.items():
                atomic_write_bytes(path, data, mode=mode)
            for path in self._staged_deletes:
                if path.exists() or path.is_symlink():
                    path.unlink()
            for hook in self._staged_hooks:
                hook.apply_fn()
                self._executed_hooks.append(hook)
                applied_descriptions.append(hook.description)
        except Exception as exc:
            logger.error("[%s] Erreur lors de l'ecriture de configuration (%s) — rollback.", self.service_name, exc)
            self._rollback()
            return TransactionOutcome(
                service_name=self.service_name,
                changed=False,
                rolled_back=True,
                error=str(exc),
                diffs=dict(self._diffs),
            )

        if self.validate_fn is not None:
            ok, diag = self.validate_fn()
            if not ok:
                logger.critical(
                    "[%s] Validation echouee — rollback automatique effectue : %s",
                    self.service_name,
                    diag,
                )
                self._rollback()
                # Re-verify after rollback so diagnostics capture post-rollback health.
                post_ok, post_diag = self.validate_fn()
                if not post_ok:
                    logger.error("[%s] Post-rollback validation notice: %s", self.service_name, post_diag)
                return TransactionOutcome(
                    service_name=self.service_name,
                    changed=False,
                    rolled_back=True,
                    error=diag,
                    diffs=dict(self._diffs),
                )

        if self.reload_fn is not None:
            reload_ok, reload_diag = self.reload_fn()
            if not reload_ok:
                logger.critical(
                    "[%s] Reload/restart echoue (%s) — rollback automatique effectue.",
                    self.service_name,
                    reload_diag,
                )
                self._rollback()
                try:
                    self.reload_fn()
                except Exception:
                    pass
                return TransactionOutcome(
                    service_name=self.service_name,
                    changed=False,
                    rolled_back=True,
                    error=f"Reload failed: {reload_diag}",
                    diffs=dict(self._diffs),
                )

        logger.info("[%s] Configuration appliquee et validee avec succes.", self.service_name)
        return TransactionOutcome(
            service_name=self.service_name,
            changed=True,
            diffs=dict(self._diffs),
            applied_hooks=applied_descriptions,
        )
