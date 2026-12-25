"""Starts the daemons, restarts them when they die and collects what they print."""
import contextlib
import os
import signal
import subprocess
import threading
import time


class Process:
    """A child process that is kept running between start() and stop()."""

    def __init__(self, name, argv, log, *, user=None, group=None, env=None, on_start=None):
        self.name = name
        self.argv = argv
        self.log = log
        self.user, self.group = user, group
        self.env = env
        self.on_start = on_start            # called after every start, e.g. to load the configuration
        self.since = 0
        self._child = None
        self._stop = None                   # an Event while the process is supposed to run
        self._thread = None
        self._lock = threading.RLock()      # one start, stop or restart at a time
        self._child_lock = threading.Lock()

    @property
    def wanted(self):
        return self._stop is not None

    @property
    def running(self):
        child = self._child
        return child is not None and child.poll() is None

    def start(self):
        with self._lock:
            if self._stop is None:
                self._stop, tried = threading.Event(), threading.Event()
                self._thread = threading.Thread(target=self._keep_running, args=(self._stop, tried), daemon=True,
                                                name=self.name)
                self._thread.start()
                tried.wait(10)

    def stop(self, timeout=8):
        with self._lock:
            if self._stop is None:
                return
            self._stop.set()
            with self._child_lock:
                child = self._child
            if child is not None and child.poll() is None:
                child.send_signal(signal.SIGTERM)
                try:
                    child.wait(timeout)
                except subprocess.TimeoutExpired:
                    self._signal_group(child, signal.SIGKILL)
            self._thread.join(5)
            self._stop = None

    def restart(self):
        with self._lock:
            self.stop()
            self.start()

    def reload(self):
        """Ask the process to read its files again (SIGHUP) without dropping anything."""
        if self.running:
            self._child.send_signal(signal.SIGHUP)

    @staticmethod
    def _signal_group(child, number):
        """To the process and those it started: each one began a session of its own, see _launch()."""
        with contextlib.suppress(ProcessLookupError):
            os.killpg(child.pid, number)

    # ------------------------------------------------------------------ in the thread
    def _keep_running(self, stop, tried):
        delay = 1
        while True:
            began = time.monotonic()
            try:
                with self._child_lock:
                    if stop.is_set():
                        return
                    child = self._child = self._launch()
                self.since = int(time.time())
            except OSError as exc:                  # out of memory, for example
                problem = "could not be started (%s)" % exc
            else:
                tried.set()
                if self.on_start:
                    threading.Thread(target=self._configure, args=(child, stop), daemon=True).start()
                reader = threading.Thread(target=self._read, args=(child.stdout,), daemon=True)
                reader.start()
                problem = "exited (%s)" % child.wait()
                # after a crash, nginx' workers would keep the port and pppd its sessions
                self._signal_group(child, signal.SIGTERM)
                reader.join(1)                      # its last words; children of its own may keep the pipe open
                self.since = 0
            tried.set()
            if stop.is_set():
                return
            if time.monotonic() - began > 60:
                delay = 1
            self.log.write("agent", "%s %s, trying again in %d s" % (self.name, problem, delay))
            if stop.wait(delay):
                return
            delay = min(delay * 2, 60)

    def _launch(self):
        return subprocess.Popen(
            self.argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=dict(os.environ, **(self.env or {})), user=self.user, group=self.group,
            extra_groups=[] if self.user is not None else None, start_new_session=True)

    def _read(self, pipe):
        with pipe:
            for line in pipe:
                self.log.write(self.name, line.decode(errors="replace"))

    def _configure(self, child, stop):
        while child.poll() is None and not stop.is_set():
            try:
                self.on_start()
                return
            except Exception as exc:
                self.log.write("agent", "%s started, but could not be configured: %s" % (self.name, exc))
                stop.wait(3)
