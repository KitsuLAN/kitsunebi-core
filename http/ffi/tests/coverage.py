# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run from http/ after cargo doc and an all-feature native build."""
import argparse
import difflib
import os
from pathlib import Path
import re
import subprocess
import sys

parser = argparse.ArgumentParser()
parser.add_argument("--write", action="store_true", help="refresh Rust inventory after manual review")
args = parser.parse_args()
target = Path(os.environ.get("CARGO_TARGET_DIR", "target"))
doc = target / "doc/kitsunebi_http"
paths = re.findall(r'href="([\w/]+\.[\w]+\.html)"',(doc / "all.html").read_text())
lines = []
for path in sorted(set(paths)):
    name = Path(path)
    kind,item,_ = name.name.split(".")
    full = "::".join((*name.parent.parts,item))
    if kind == "fn":
        lines.append(full+"()")
        continue
    page = re.split(r'id="(?:trait|synthetic|blanket)-implementations"', (doc / path).read_text())[0]
    methods=sorted(set(re.findall(r'id="method\.(\w+)"',page)))
    if methods:
        lines.append(full+" "+" ".join(methods))

if not any(line.startswith("Session ") for line in lines):
    sys.exit("Unexpected rustdoc format")
inventory = Path("ffi/RUST_API.txt")
result = "\n".join(sorted(lines)) + "\n"
if args.write:
    inventory.write_text(result)
elif result != inventory.read_text():
    print("".join(difflib.unified_diff(inventory.read_text().splitlines(True), result.splitlines(True))))
    sys.exit("Review new Rust entry points before updating RUST_API.txt")

mac = sys.platform == "darwin"
lib = target / "debug" / ("libkitsunebi_http_ffi.dylib" if mac else "libkitsunebi_http_ffi.so")
cmd = ["nm", "-gU"] if mac else ["nm", "-D", "--defined-only"]
symbols = subprocess.check_output([*cmd, lib], text=True)
exported = set(re.findall(r"\s_?(kn_\w+)$", symbols, re.M))
header = "\n".join(p.read_text() for p in Path("ffi/include").glob("kitsunebi*.h"))
header = re.sub(r"/\*.*?\*/", "", header, flags=re.S)
declared = set(re.findall(r"\b(kn_\w+)\s*\(", header))
if not mac:
    declared.discard("kn_vault_keychain")
if declared != exported:
    sys.exit(f"missing exports {sorted(declared-exported)}, missing declarations {sorted(exported-declared)}")
print(f"{len(lines)} Rust inventory entries, {len(exported)} C symbols")
