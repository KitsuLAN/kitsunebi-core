# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare trusted C11 SDK headers with a published Git revision on this host."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

FFI = Path(__file__).resolve().parents[1]
BASE = "5f008a93cb46d4865ae0f5fd07aa069fe3e08be2"
FEATURES = "HTTP2 WSS BITTORRENT RECOVERY LAN_PAIR SWARM_TCP CONFIDENTIAL VAULT".split()


def baseline(directory, revision):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=FFI)

    commit = git("rev-parse", "--verify", "--end-of-options", revision + "^{commit}").decode().strip()
    tree = commit + ":http/ffi/include"
    for filename in git("ls-tree", "--full-tree", "--name-only", tree).decode().splitlines():
        if re.fullmatch(r"kitsunebi\w*\.h", filename):
            (directory / filename).write_bytes(git("show", tree + "/" + filename))
    return commit


def inventory(include, features, functions=None):
    flags = [os.environ.get("CLANG", "clang"), "-std=c11", "-x", "c", "-I", str(include)]
    flags.extend("-DKN_" + feature for feature in features)
    source = '#include <kitsunebi.h>\n'

    def compile_c(*options):
        return subprocess.check_output([*flags, *options, "-"], input=source, text=True)

    ast = json.loads(compile_c("-Xclang", "-ast-dump=json", "-fsyntax-only"))["inner"]
    records = {n["id"]: n for n in ast if n["kind"] == "RecordDecl" and n.get("completeDefinition")}
    macros = compile_c("-E", "-dM")
    constants = set(re.findall(r"^#define (KN_\w+) ", macros, re.M))
    constants.difference_update("KN_" + feature for feature in FEATURES)
    result = {}
    measures = {}
    for node in ast:
        name = node.get("name", "")
        kind = node["kind"]
        if kind == "EnumDecl":
            constants.update(item["name"] for item in node.get("inner", [])
                             if item.get("name", "").startswith("KN_"))
        if not name.startswith("kn_") or kind not in ("TypedefDecl", "FunctionDecl"):
            continue
        result[name] = node["type"]["qualType"]
        if kind == "FunctionDecl" and functions is not None:
            functions.add(name)
        if kind != "TypedefDecl":
            continue
        tag = node["inner"][0].get("ownedTagDecl", {})
        if tag.get("id") not in records:
            continue  # Opaque handles, callbacks and array aliases.
        measures[name + ".sizeof"] = f"sizeof({name})"
        measures[name + ".align"] = f"_Alignof({name})"
        fields = records[tag["id"]]["inner"]
        result[name + ".members"] = tuple(f["name"] for f in fields if f["kind"] == "FieldDecl")
        for field in fields:
            if field["kind"] == "FieldDecl":
                member = field["name"]
                result[f"{name}.{member}"] = field["type"]["qualType"]
                measures[f"{name}.{member}.offset"] = f"offsetof({name}, {member})"
    if not {"kn_read", "kn_blob.size", "kn_result.code"} <= result.keys() or "KN_OK" not in constants:
        raise ValueError("Incomplete Clang AST for Kitsunebi")
    measures.update((name, name) for name in sorted(constants))
    # Let the target C compiler evaluate alignment, padding and integer expressions.
    source += "#include <stdio.h>\nint main(void) {\n"
    for key, expr in measures.items():
        source += f'printf("{key} %llu\\n", (unsigned long long)({expr}));\n'
    source += "return 0; }\n"
    with tempfile.TemporaryDirectory() as tmp:
        probe = Path(tmp) / "probe"
        compile_c("-o", str(probe))
        for line in subprocess.check_output([probe], text=True).splitlines():
            key, value = line.split()
            result[key] = int(value)
    return result


def changes(old, new):
    for key in sorted(old):
        if key == "KN_API_REVISION" and new.get(key, -1) >= old[key]:
            continue
        if new.get(key) != old[key]:
            yield f"{key}: {old[key]} -> {new.get(key, 'removed')}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default=BASE)
    parser.add_argument("--include", type=Path, default=FFI / "include")
    parser.add_argument("--library", type=Path, help="load a trusted all-feature shared library")
    args = parser.parse_args()
    functions = set()
    failed = False
    with tempfile.TemporaryDirectory() as tmp:
        print("Baseline", baseline(Path(tmp), args.base))
        for features in [[], *[[feature] for feature in FEATURES], FEATURES]:
            label = "all" if features == FEATURES else "".join(features) or "base"
            old = inventory(Path(tmp), features, functions)
            new = inventory(args.include, features)
            errors = list(changes(old, new))
            print(f"{label}: {len(old)} checks, {len(errors)} incompatible changes")
            for error in errors:
                print(" ", error)
            failed |= bool(errors)
    if args.library:
        library = ctypes.CDLL(str(args.library.resolve()))
        missing = sorted(name for name in functions if not hasattr(library, name))
        print(f"Library: {len(functions)} required symbols, {len(missing)} missing")
        if missing:
            print("Missing:", ", ".join(missing))
            return 1
        library.kn_abi_version.restype = ctypes.c_uint32
        if library.kn_abi_version() != old["KN_ABI_VERSION"]:
            print("Library ABI version mismatch")
            return 1
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
