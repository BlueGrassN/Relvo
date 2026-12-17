"""Advance only the local test children's wall clocks, never monotonic time."""
import subprocess
import sys
import time


def install_clock(fixture, library):
    assert library and library.is_file(), '--clock requires a trusted local libfaketime shared library'
    stamp = fixture.root / 'fixture-clock'
    inherited = fixture.children.environment

    def environment():
        return dict(inherited(), LD_PRELOAD=str(library), FAKETIME_TIMESTAMP_FILE=str(stamp),
                    FAKETIME_NO_CACHE='1', FAKETIME_DONT_FAKE_MONOTONIC='1',
                    DONT_FAKE_MONOTONIC='1', NO_FAKE_STAT='1')

    def offset(seconds):
        tmp = stamp.with_suffix('.tmp')
        tmp.write_text(f'+{seconds}s\n')
        tmp.replace(stamp)
        before = time.monotonic()
        command = [sys.executable, '-B', '-c', 'import time; print(time.time(), time.monotonic())']
        observed = subprocess.check_output(command, text=True, env=environment(), timeout=5)
        wall, monotonic = map(float, observed.split())
        assert abs(wall - time.time() - seconds) < 2 and before <= monotonic <= time.monotonic()

    offset(0)
    fixture.children.environment = environment
    fixture.offset = offset
