#!/usr/bin/env python3
"""Write THIRD-PARTY-NOTICES.txt from the locked dependency graph."""
import json, pathlib, subprocess
def meta(t): return json.loads(subprocess.check_output(["cargo", "metadata", "--locked", "--format-version=1", "--filter-platform", t]))
used, pk = set(), {}
for t in ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"):
    m = meta(t); used |= {n["id"] for n in m["resolve"]["nodes"]}; pk |= {p["id"]: p for p in m["packages"]}
ps = sorted((pk[i] for i in used if pk[i]["source"] or "/vendor/" in pk[i]["manifest_path"]), key=lambda p: p["name"])
out = [f"TITAN TUNNEL uses {len(ps)} third-party Rust packages (including build tools).\n"]
out += [f"{p['name']} {p['version']}  {p['license'] or p['license_file']}  {p['repository'] or ''}" for p in ps]
texts = {}
for p in ps:
    for f in sorted(pathlib.Path(p["manifest_path"]).parent.iterdir()):
        if f.is_file() and f.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT")):
            texts.setdefault(f.read_text(errors="replace").strip(), []).append(f"{p['name']} ({f.name})")
for t, who in texts.items(): out += ["\n" + "=" * 78, "Applies to: " + ", ".join(who), "", t]
out += ["\n" + "=" * 78, "Applies to: the Onest and JetBrains Mono fonts in the web panel (https://github.com/googlefonts/onest, https://github.com/JetBrains/JetBrainsMono)", "", pathlib.Path("src/panel/web/FONT-LICENSE.txt").read_text().strip(),
        "\n" + "=" * 78, "SQLite, compiled into titan-panel, is in the public domain (https://sqlite.org/copyright.html)."]
pathlib.Path("THIRD-PARTY-NOTICES.txt").write_text("\n".join(out) + "\n")
print(len(ps), "packages;", "licenses:", sorted({p["license"] or "file" for p in ps}))
