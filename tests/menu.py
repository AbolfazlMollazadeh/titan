#!/usr/bin/env python3
"""Drives the interactive menu through a pseudo terminal (run by menu.sh)."""
import os, pty, re, select, subprocess, sys, time
def session(env, steps, timeout=25):
    """steps: list of (expected text, reply). Returns the cleaned transcript."""
    pid, fd = pty.fork()
    if pid == 0: os.execvpe("bash", ["bash", env["MENU"]], {**os.environ, **env})
    out = ""; pos = 0
    def pump(t):
        nonlocal out
        if select.select([fd], [], [], t)[0]:
            try: d = os.read(fd, 65536)
            except OSError: return False
            if not d: return False
            out += re.sub(r"\x1b\[[0-9;]*m", "", d.decode(errors="replace")).replace("\r", "")
        return True
    for want, reply in steps:
        end = time.time() + timeout
        while want not in out[pos:]:
            if time.time() > end or not pump(0.2):
                if want not in out[pos:]: print(out); print(f"\nMISSING: {want!r}"); os.kill(pid, 9); os.waitpid(pid, 0); sys.exit(1)
        pos = out.index(want, pos) + len(want)
        if reply is not None: os.write(fd, (reply + "\n").encode())
    end = time.time() + 5
    while time.time() < end and pump(0.2): pass
    try: os.kill(pid, 9)
    except OSError: pass
    os.waitpid(pid, 0); return out
