"""Drive the interactive enrollment prompt in a private terminal for local tests."""
import os
import pty
import select
import subprocess
import termios


def run_join(command, token, *, env, cwd=None, timeout=15):
    assert '/dev/tty' in command and token not in command
    master, slave = pty.openpty()
    try:
        initial = termios.tcgetattr(slave)
        args = ['setsid', '-c', 'sh', '-c', command]
        with subprocess.Popen(args, stdin=slave, env=env, cwd=cwd, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                prompt = b''
                while not prompt.endswith(b'Enrollment token: '):
                    assert len(prompt) < 1024 and select.select([master], [], [], 5)[0], 'missing prompt'
                    prompt += os.read(master, 1024)
                assert not termios.tcgetattr(slave)[3] & termios.ECHO
                os.write(master, (token + '\n').encode())
                out, err = proc.communicate(timeout=timeout)
                assert token not in out + err
                assert termios.tcgetattr(slave) == initial
                return subprocess.CompletedProcess(args, proc.returncode, out, err)
            finally:
                if proc.poll() is None:
                    proc.kill()
    finally:
        os.close(slave)
        os.close(master)
