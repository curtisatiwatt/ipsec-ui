"""Process: daemons that are kept running. Tested with small shell scripts."""
import pathlib
import subprocess
import threading
import time

import pytest

from ipsecui.agent.supervisor import Process

from fakes import QuietLog


def wait_for(condition, seconds=8):
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.02)


@pytest.fixture
def daemon(tmp_path):
    made = []

    def _daemon(script, **options):
        process = Process("daemon", ["sh", "-c", script], QuietLog(), **options)
        made.append(process)
        return process
    yield _daemon
    for process in made:
        process.stop()


def texts(process):
    return [text.strip() for _, _, text in process.log.tail(100)]


def test_start_and_stop(daemon):
    process = daemon("echo hello; exec sleep 60")
    process.start()
    assert process.running and process.wanted and process.since
    wait_for(lambda: "hello" in texts(process))
    process.start()                                         # already runs: nothing happens
    process.stop()
    assert not process.running and not process.wanted and process.since == 0


def test_comes_back_after_a_crash(daemon):
    process = daemon("exec sleep 60")
    process.start()
    first = process._child
    first.kill()
    wait_for(lambda: process.running and process._child is not first)
    assert any("exited (-9), trying again in 1 s" in t for t in texts(process))


def test_stop_ends_the_waiting_for_a_restart(daemon):
    process = daemon("exit 3")
    process.start()
    wait_for(lambda: any("exited (3)" in t for t in texts(process)))
    began = time.monotonic()
    process.stop()
    assert time.monotonic() - began < 0.9 and not process.wanted


def test_overlapping_restarts_leave_one_process(daemon, tmp_path):
    (tmp_path / "pids").touch()
    process = daemon("echo $$ >> %s/pids; exec sleep 60" % tmp_path)
    process.start()
    threads = [threading.Thread(target=process.restart) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    current = str(process._child.pid)
    wait_for(lambda: current in (tmp_path / "pids").read_text().split())
    alive = [pid for pid in (tmp_path / "pids").read_text().split()
             if subprocess.run(["kill", "-0", pid], capture_output=True).returncode == 0]
    assert alive == [current]


def test_a_start_that_fails_is_repeated(daemon):
    process = daemon("exec sleep 60")
    process.argv = ["/nowhere/daemon"]
    process.start()
    assert process.wanted and not process.running
    process.argv = ["sleep", "60"]
    wait_for(lambda: process.running)


def test_a_configuration_that_fails_is_repeated(daemon):
    calls = []

    def configure():
        calls.append(1)
        if len(calls) < 2:
            raise OSError("not listening yet")
    process = daemon("exec sleep 60", on_start=configure)
    process.start()
    wait_for(lambda: len(calls) == 2)


def alive(pid):
    """Zombies are not: the test's container has nobody who picks them up."""
    try:
        return pathlib.Path("/proc/%s/stat" % pid).read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except FileNotFoundError:
        return False


@pytest.mark.parametrize("end", ["crash", "stop"])
def test_nothing_is_left_behind(daemon, tmp_path, end):
    """nginx' workers would keep the port, for example, and the next nginx could not start."""
    stubborn = "trap '' TERM; " if end == "stop" else ""        # it has to be forced
    process = daemon(stubborn + "sleep 60 & echo child $!; wait")
    process.start()
    wait_for(lambda: any(t.startswith("child ") for t in texts(process)))
    pid = next(t for t in texts(process) if t.startswith("child ")).split()[1]
    assert alive(pid)
    if end == "stop":
        process.stop(timeout=0.3)
    else:
        process._child.kill()
    wait_for(lambda: not alive(pid))


def test_children_of_a_dead_daemon_do_not_delay_its_restart(daemon):
    process = daemon("trap '' TERM; sleep 6 & exit 1")      # the sleep keeps stdout open, like pppd does
    process.start()
    wait_for(lambda: any("exited (1)" in t for t in texts(process)), 4)
