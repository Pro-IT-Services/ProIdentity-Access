#!/usr/bin/env python3
"""Somebody at a terminal who answers one question: answer.py QUESTION ANSWER COMMAND

Runs the command in a terminal of its own, types the answer and Enter as soon as the question stands there, shows everything, and
ends with the command's exit code. (What is typed before gets lost: sudo empties its terminal when it starts.)
"""
import os
import pty
import sys

question, answer, command = sys.argv[1:]
pid, terminal = pty.fork()
if pid == 0:
    os.execvp('bash', ['bash', '-c', command])
said, asked = b'', False
while True:
    try:
        data = os.read(terminal, 65536)
    except OSError: # the other side is closed
        break
    if not data:
        break
    said += data
    sys.stdout.buffer.write(data)
    sys.stdout.flush()
    if not asked and question.encode() in said:
        os.write(terminal, answer.encode() + b'\n')
        asked = True
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
