# -*- coding: utf-8 -*-
"""Safe command runner with dry-run/check awareness and full process-group timeout kills."""

from __future__ import annotations

import logging
import os
import signal
import subprocess
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence

logger = logging.getLogger("guardian.runner")

DEFAULT_ENV_OVERRIDES = {
    "DEBIAN_FRONTEND": "noninteractive",
    "LC_ALL": "C",
    "LANG": "C",
}


@dataclass
class CmdResult:
    """Normalized result of a subprocess execution."""

    cmd: List[str]
    returncode: int
    stdout: str
    stderr: str
    skipped_dry_run: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class CommandError(RuntimeError):
    """Raised when a checked system command fails."""


class CommandRunner:
    """Executes system commands while respecting dry-run / check-only modes."""

    def __init__(self, dry_run: bool = False, check_only: bool = False) -> None:
        self.dry_run = dry_run
        self.check_only = check_only
        self.planned_actions: List[str] = []

    @property
    def is_readonly_mode(self) -> bool:
        return self.dry_run or self.check_only

    def run(
        self,
        cmd: Sequence[str],
        *,
        check: bool = False,
        read_only: bool = False,
        timeout: int = 120,
        input_text: Optional[str] = None,
        env_extra: Optional[Dict[str, str]] = None,
    ) -> CmdResult:
        cmd_list = [str(c) for c in cmd]
        cmd_str = " ".join(cmd_list)

        if self.is_readonly_mode and not read_only:
            action = f"Command: {cmd_str}"
            self.planned_actions.append(action)
            logger.info("[DRY-RUN] Commande simulee : %s", cmd_str)
            return CmdResult(
                cmd=cmd_list,
                returncode=0,
                stdout="",
                stderr="",
                skipped_dry_run=True,
            )

        env = {**os.environ, **DEFAULT_ENV_OVERRIDES}
        if env_extra:
            env.update(env_extra)

        logger.debug("Executing command: %s", cmd_str)
        try:
            proc = subprocess.Popen(
                cmd_list,
                stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                start_new_session=(os.name == "posix"),
            )
        except FileNotFoundError as exc:
            res = CmdResult(cmd=cmd_list, returncode=127, stdout="", stderr=str(exc))
            if check:
                raise CommandError(f"Command not found: {cmd_str}: {exc}") from exc
            return res

        try:
            stdout_str, stderr_str = proc.communicate(input=input_text, timeout=timeout)
        except subprocess.TimeoutExpired:
            if os.name == "posix":
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    proc.kill()
            else:
                proc.kill()
            out_rem, err_rem = proc.communicate()
            stdout_val = out_rem if isinstance(out_rem, str) else ""
            stderr_val = err_rem if isinstance(err_rem, str) else ""
            res = CmdResult(
                cmd=cmd_list,
                returncode=124,
                stdout=stdout_val.strip(),
                stderr=f"Timeout after {timeout}s: {stderr_val.strip()}",
            )
            if check:
                raise CommandError(f"Command timed out ({timeout}s): {cmd_str}")
            return res

        res = CmdResult(
            cmd=cmd_list,
            returncode=proc.returncode,
            stdout=(stdout_str or "").strip(),
            stderr=(stderr_str or "").strip(),
        )
        if check and res.returncode != 0:
            raise CommandError(f"Command failed ({res.returncode}): {cmd_str}\n{res.stderr}")
        return res
