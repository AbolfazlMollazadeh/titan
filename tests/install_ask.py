#!/usr/bin/env python3
"""The questions of install.sh, answered like a person (disposable machine; for iran something must listen on port 443). usage: install_ask.py DIR iran|node|no|upgrade [CODE]"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import menu
d, what = sys.argv[1:3]
env = {"MENU": d + "/install.sh", "PATH": os.environ["PATH"], "TERM": "xterm"}
accel = lambda a: [("Switch it on? (Y/n)", a)] + ([("accelerator is on", None)] if not a else []) if int(os.uname().release.split(".")[0]) >= 6 else []
if what == "iran":
    o = menu.session(env, [("your Iran server", None), ("Go on? (Y/n)", ""), ("CHECKS", None), ("engine is running", None)] + accel("") + [("Address of this server", "198.51.100.1"), ("Panel port", "443"), ("is in use by another program", None), ("Panel port", "8443"), ("User name", ""), ("Password", "short"), ("✗", None),
        ("Password", "Lab-pass-2026x"), ("The same again", "Lab-pass-2026y"), ("different", None), ("Password", "Lab-pass-2026x"), ("The same again", "Lab-pass-2026x"),
        ("ecret path", "labpath1"), ("2. Files of your own", None), ("Certificate", ""), ("Apply this?", ""), ("OPEN THE PANEL", None), ("https://198.51.100.1:8443/labpath1/", None), ("choose Nodes, Add node", None), ("done in the web panel", None)], 90)
elif what == "no": o = menu.session(env, [("Go on? (Y/n)", "n"), ("Nothing changed.", None)], 20)
elif what == "node": o = menu.session({**env}, [("engine is running", None)] + accel("n") + [("Join code", sys.argv[3]), ("this server is a node of the panel", None), ("on your Iran server", None)], 90)
elif what == "upgrade": o = menu.session(env, [("Installed here", None), ("engine is running", None), ("web panel is running", None), ("done in the web panel", None)], 90)
print(o); print("PASS  installer questions:", what)
