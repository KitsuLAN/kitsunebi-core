# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run from http/ after cargo doc and an all-feature native build."""
import argparse
import difflib
import html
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
signatures = {}
def clean(s):
    return " ".join(html.unescape(re.sub(r"<[^>]*>", "", s)).split())

for path in sorted(set(paths)):
    name = Path(path)
    kind,item,_ = name.name.split(".")
    full = "::".join((*name.parent.parts,item))
    if kind == "fn":
        page = (doc / path).read_text()
        signatures[full] = clean(re.search(r'<pre class="rust item-decl">(.*?)</pre>', page, re.S)[1])
        lines.append(full+"()")
        continue
    page = re.split(r'id="(?:trait|synthetic|blanket)-implementations"', (doc / path).read_text())[0]
    methods=sorted(set(re.findall(r'id="(?:ty)?method\.(\w+)"',page)))
    for method in methods:
        section = re.split(fr'id="(?:ty)?method\.{method}"', page, maxsplit=1)[1]
        signature = re.search(r'<h4 class="code-header">(.*?)</h4>', section, re.S)
        if not signature:
            sys.exit(f"Missing signature for {full}::{method}")
        signatures[f"{full}::{method}"] = clean(signature[1])
    if methods:
        lines.append(full+" "+" ".join(methods))

if not any(line.startswith("Session ") for line in lines):
    sys.exit("Unexpected rustdoc format")
inventory = Path("ffi/RUST_API.txt")
result = "\n".join(sorted(lines)) + "\n"
mac = sys.platform == "darwin"
lib = target / "debug" / ("libkitsunebi_http_ffi.dylib" if mac else "libkitsunebi_http_ffi.so")
cmd = ["nm", "-gU"] if mac else ["nm", "-D", "--defined-only"]
symbols = subprocess.check_output([*cmd, lib], text=True)
exported = set(re.findall(r"\s_?(kn_\w+)$", symbols, re.M))
header = "\n".join(p.read_text() for p in Path("ffi/include").glob("kitsunebi*.h"))
header = re.sub(r"/\*.*?\*/", "", header, flags=re.S)
declared = set(re.findall(r"\b(kn_\w+)\s*\(", header))
# Check the actual extern declarations as well as linker names. This project
# uses named callbacks, Option for nullable pointers and Out for outputs.
def arguments(raw):
    args, depth, start = [], 0, 0
    for i, char in enumerate(raw):
        if char in "(<[":
            depth += 1
        elif char in ")>]" and raw[i-1:i] != "-":
            depth -= 1
        elif char == "," and not depth:
            args.append(raw[start:i].strip())
            start = i+1
    last = raw[start:].strip()
    if last and last != "void":
        args.append(last)
    return args

def check_abi(header, declared):
    rust = "\n".join(p.read_text() for p in Path("ffi/src").rglob("*.rs"))
    rust = re.sub(r"//[^\n]*", "", rust)
    impls = {name: ("void", ["ptr"]) for name in re.findall(r"release!\(\s*(kn_\w+),", rust)}
    kinds = {"Status":"kn_result","usize":"size_t","u32":"uint32_t","u64":"uint64_t",
             "u16":"uint16_t","u8":"uint8_t","i64":"int64_t","i32":"int32_t",
             "Version":"kn_delivery_revision","Object":"kn_delivery_target",
             "delivery::Object":"kn_delivery_target","Job":"kn_job",
             "Limits":"kn_repair_budget","Str":"ptr"}
    for name, params, result in re.findall(
            r'extern "C" fn (kn_\w+)(?:<[^>]+>)?\s*\((.*?)\)\s*(?:->\s*(\w+))?\s*\{', rust, re.S):
        args = []
        for field in arguments(params):
            kind = field.split(":",1)[1].strip()
            if kind.startswith(("*", "Option<", "Out<", "&")):
                args.append("ptr")
            else:
                args.append(kinds.get(kind, kind))
        impls[name] = (kinds.get(result, result or "void"), args)
    prototypes = {}
    callbacks = set(re.findall(r"typedef\s+\w+\s*\*?\s*\(\s*\*\s*(kn_\w+)\s*\)", header))
    for result, name, params in re.findall(
            r"^(\w+)\s+(kn_\w+)\s*\(([^;]*)\)\s*;",header,re.M):
        args = []
        for field in arguments(params):
            kind = field.split()[0]
            args.append("ptr" if "*" in field or "[" in field or kind in callbacks else kind)
        prototypes[name] = (result,args)
    for name in sorted(declared):
        if name not in impls or impls[name] != prototypes.get(name):
            print(name, "Rust", impls.get(name), "C", prototypes.get(name))
    if impls != prototypes or declared != prototypes.keys():
        sys.exit("Review C ABI return types and argument shapes")
check_abi(header, declared)

# Each entry has a reviewed counterpart or an explicit boundary.
# Keep the mapping independent of --write so inventory refresh cannot certify a new method.
mapping = {}
for row in Path("ffi/PARITY.tsv").read_text().splitlines():
    if not row or row.startswith("#"):
        continue
    name, mode, symbols = row.split("\t")
    if name in mapping or mode not in {"api", "composed", "external"}:
        sys.exit(f"Invalid parity entry {row}")
    functions = set(symbols.split())
    if mode == "external":
        if not name.startswith(("lan::ScopedIp::", "portable::recovery::placement::distributed::gossip::SigningKey::")):
            sys.exit(f"Review external type {name}")
    elif not functions or not functions <= declared:
        sys.exit(f"Undeclared counterpart for {name}: {functions - declared}")
    mapping[name] = mode
# Keychain is the one macOS-only method. Keep the canonical inventory
# complete on other hosts without pretending that it was tested there.
snapshot = Path("ffi/RUST_SIGNATURES.txt")
keychain = "confidential::vault::Vault::keychain"
expected = set(mapping)
if not mac:
    expected.discard(keychain)
if expected != signatures.keys():
    sys.exit(f"Unmapped Rust APIs {sorted(signatures.keys()-expected)}, obsolete entries {sorted(expected-signatures.keys())}")

def baseline(path):
    text = path.read_text()
    if not mac:
        if path == inventory:
            text = re.sub(r"^(confidential::vault::Vault .*) keychain\b",r"\1",text,flags=re.M)
        else:
            text = "".join(line for line in text.splitlines(True) if not line.startswith(keychain+"\t"))
    return text

current = "".join(f"{key}\t{signatures[key]}\n" for key in sorted(signatures))
if not args.write:
    for path, actual in [(snapshot,current),(inventory,result)]:
        previous = baseline(path)
        if previous != actual:
            print("".join(difflib.unified_diff(previous.splitlines(True),actual.splitlines(True))))
            sys.exit(f"Review changes to {path} before refreshing the inventory")

cpp = "\n".join(p.read_text() for p in Path("ffi/include").glob("kitsunebi*.hpp"))
cpp = re.sub(r"/\*.*?\*/|//[^\n]*", "", cpp, flags=re.S)
used = set(re.findall(r"\bkn_\w+\b",cpp))
# Single-worker convenience methods delegate to their parallel variants.
for short in ("kn_prefetch_peers","kn_prefetch_adaptive"):
    if short+"_parallel" in used and re.search(r"\b"+short[3:]+r"\s*\(",cpp):
        used.add(short)
if declared - used:
    sys.exit(f"Missing C++ references {sorted(declared-used)}")

if not mac:
    declared.discard("kn_vault_keychain")
if declared != exported:
    sys.exit(f"missing exports {sorted(declared-exported)}, missing declarations {sorted(exported-declared)}")
if args.write:
    if not mac:
        previous = next(line for line in snapshot.read_text().splitlines() if line.startswith(keychain+"\t"))
        current = "\n".join(sorted([*current.splitlines(), previous]))+"\n"
        result = re.sub(r"^confidential::vault::Vault (.*)$",
                        lambda m: "confidential::vault::Vault "+" ".join(sorted([*m[1].split(),"keychain"])),
                        result,flags=re.M)
    inventory.write_text(result)
    snapshot.write_text(current)
counts = {kind: sum(mapping[name] == kind for name in expected)
          for kind in ("api", "composed", "external")}
print(f"{len(signatures)} Rust methods/functions {counts}, {len(exported)} C symbols")
