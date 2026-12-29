#!/usr/bin/env python3
"""Starts an update in a terminal of its own, as ssh does it, and breaks it off when the
service is in this state: breakoff.py hangup|ctrl-c STATE COMMAND...

hangup closes the terminal, as a lost connection does. ctrl-c is the person. It shows
what the command wrote, and ends with it.
"""
import os
import pty
import select
import signal
import subprocess
import sys
import time

pid, terminal = pty.fork()
if pid == 0:
    # A signal that is ignored at the start, as after nohup, can't be trapped any more.
    for s in signal.SIGHUP, signal.SIGINT, signal.SIGPIPE, signal.SIGTERM:
        signal.signal(s, signal.SIG_DFL)
    os.execvp(sys.argv[3], sys.argv[3:])
done = False
while True:
    if select.select([terminal], [], [], 0.1)[0]:
        try:
            data = os.read(terminal, 4096)
        except OSError:  # it has ended
            break
        sys.stdout.buffer.write(data)
        sys.stdout.flush()
    state = subprocess.run(['systemctl', 'is-active', 'proidentity'], capture_output=True, text=True).stdout.strip()
    if state == sys.argv[2] and not done:
        done = True
        if sys.argv[1] == 'hangup':
            os.close(terminal)
            break
        time.sleep(1)
        os.write(terminal, b'\x03')
os.waitpid(pid, 0)
