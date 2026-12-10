#!/usr/bin/env python3
"""Recompute sha256 pins in docs/adr/consolidated/index.json from the slot files."""
import hashlib, json, pathlib, re, sys
d = pathlib.Path("docs/adr/consolidated")
p = d / "index.json"
text = p.read_text()
idx = json.loads(text)
changed = 0
for slot in idx["slots"]:
    h = hashlib.sha256((d / slot["path"]).read_bytes()).hexdigest()
    if h != slot["sha256"]:
        text = text.replace(slot["sha256"], h)
        changed += 1
p.write_text(text)
print(f"repin: {changed} pin(s) updated")
