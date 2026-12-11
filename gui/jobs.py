"""A cancellable subprocess job, independent of the toolkit."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
from typing import Sequence


class JobCancelled(Exception):
    """Raised in the worker when the user cancels."""


class Job:
    """Run one command at a time and allow it to be stopped from another thread."""

    def __init__(self) -> None:
        self.cancelled = False
        self._process: subprocess.Popen | None = None
        self._lock = threading.Lock()

    def run(
        self,
        command: Sequence[str],
        *,
        input: str | None = None,
        timeout: float = 600,
        capture_output: bool = True,
        text: bool = True,
    ) -> subprocess.CompletedProcess:
        """Like ``subprocess.run``, but interruptible through :meth:`cancel`."""
        pipe = subprocess.PIPE if capture_output else None
        options = {} if sys.platform == "win32" else {"start_new_session": True}
        with self._lock:
            if self.cancelled:
                raise JobCancelled("Cancelled")
            process = self._process = subprocess.Popen(
                list(command),
                stdin=subprocess.PIPE if input is not None else None,
                stdout=pipe,
                stderr=pipe,
                text=text,
                **options,
            )
        try:
            stdout, stderr = process.communicate(input, timeout=timeout)
        except BaseException:
            self._kill(process)
            process.communicate()
            raise
        finally:
            self._process = None
        if self.cancelled:
            raise JobCancelled("Cancelled")
        return subprocess.CompletedProcess(
            list(command), process.returncode, stdout, stderr
        )

    def cancel(self) -> None:
        with self._lock:
            self.cancelled = True
            if self._process is not None:
                self._kill(self._process)

    @staticmethod
    def _kill(process: subprocess.Popen) -> None:
        """Stop the whole tree: a one-file executable runs the work in a child."""
        if process.poll() is not None:
            return
        try:
            if sys.platform == "win32":
                subprocess.run(
                    ["taskkill", "/T", "/F", "/PID", str(process.pid)],
                    capture_output=True,
                    check=False,
                )
            else:
                os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            process.kill()
