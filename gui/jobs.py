"""A cancellable subprocess job, independent of the toolkit."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
from typing import Sequence


CLEANUP_WAIT = 5.0  # seconds to wait for pipes to drain after a kill
KILL_WAIT = 10.0  # seconds to let taskkill finish


class JobCancelled(Exception):
    """Raised in the worker when the user cancels."""


class Job:
    """Run one command at a time and allow it to be stopped from another thread."""

    def __init__(self) -> None:
        self.cancelled = False
        self._process: subprocess.Popen | None = None
        self._lock = threading.Lock()
        self._idle = threading.Event()
        self._idle.set()

    def wait(self, timeout: float) -> bool:
        """Wait until no command is running; True if the job is idle."""
        return self._idle.wait(timeout)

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
            self._idle.clear()
        try:
            stdout, stderr = process.communicate(input, timeout=timeout)
        except BaseException:
            self._kill(process, force_group=True)
            try:
                process.communicate(timeout=CLEANUP_WAIT)
            except (subprocess.TimeoutExpired, OSError, ValueError):
                pass
            raise
        finally:
            self._process = None
            self._idle.set()
        # A Cancel that arrives after the command already succeeded must not
        # throw the finished result away.
        if self.cancelled and process.returncode != 0:
            raise JobCancelled("Cancelled")
        return subprocess.CompletedProcess(
            list(command), process.returncode, stdout, stderr
        )

    def cancel(self) -> None:
        """Request a stop. Safe on the Tk thread: killing never blocks it."""
        with self._lock:
            self.cancelled = True
            process = self._process
        if process is None:
            return
        if sys.platform == "win32":
            # taskkill can take a while; keep it off the caller's thread.
            threading.Thread(
                target=self._kill, args=(process,), daemon=True
            ).start()
        else:
            self._kill(process)

    @staticmethod
    def _kill(process: subprocess.Popen, *, force_group: bool = False) -> None:
        """Stop the whole tree: a one-file executable runs the work in a child.

        ``force_group`` also signals the POSIX process group when the leader has
        already exited, because a descendant can still hold the pipes open.
        """
        if sys.platform == "win32":
            if process.poll() is not None:
                return
            try:
                result = subprocess.run(
                    ["taskkill", "/T", "/F", "/PID", str(process.pid)],
                    capture_output=True,
                    check=False,
                    timeout=KILL_WAIT,
                )
                failed = result.returncode != 0
            except (OSError, subprocess.SubprocessError):
                failed = True
            # A failed taskkill only proves the tree is still up; stop at
            # least the direct child so the worker does not run on.
            if failed and process.poll() is None:
                try:
                    process.kill()
                except OSError:
                    pass
            return
        if process.poll() is not None and not force_group:
            return
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            if process.poll() is None:
                try:
                    process.kill()
                except OSError:
                    pass
