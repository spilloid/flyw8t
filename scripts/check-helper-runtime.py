#!/usr/bin/env python3
"""Check the Windows x64 helper's imports without launching its consent UI."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


def llvm_readobj(explicit):
    if explicit:
        return explicit
    found = shutil.which("llvm-readobj")
    if found:
        return found
    if os.name == "nt":
        installed = Path(os.environ.get("ProgramFiles", "C:/Program Files"))
        installed /= "LLVM/bin/llvm-readobj.exe"
        if installed.is_file():
            return str(installed)
    raise ValueError("LLVM llvm-readobj is required; put it on PATH or use --llvm-readobj.")


def inspect(output):
    errors = []
    formats = re.findall(r"^Format:\s*(.+)$", output, re.MULTILINE)
    if formats != ["COFF-x86-64"]:
        errors.append(f"expected one Windows x64 COFF image, found formats {formats!r}")

    # Limit Name fields to actual import records, including delay imports.
    headings = re.findall(r"^(?:Import|DelayImport) \{$", output, re.MULTILINE)
    blocks = re.findall(
        r"^(?:Import|DelayImport) \{\n(.*?)^\}", output, re.MULTILINE | re.DOTALL
    )
    imports = []
    if not blocks or len(blocks) != len(headings):
        errors.append("missing or incomplete DLL import records")
    for block in blocks:
        names = re.findall(r"^  Name:[ \t]*(\S[^\r\n]*)$", block, re.MULTILINE)
        if len(names) != 1:
            errors.append(f"expected one Name field per import, found {names!r}")
        imports.extend(name.strip() for name in names)
    for name in imports:
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\.dll", name, re.IGNORECASE):
            errors.append(f"invalid DLL import name: {name!r}")
    redistributable = re.compile(
        r"(?:(?:vcruntime|msvcp|msvcr|concrt|vccorlib|vcomp)[0-9][^.]*|ucrtbased)\.dll",
        re.IGNORECASE,
    )
    forbidden = [
        name for name in imports if redistributable.fullmatch(re.split(r"[/\\]", name)[-1])
    ]
    if forbidden:
        errors.append(f"VC redistributable DLL imports: {', '.join(forbidden)}")

    flags = re.findall(r"^\s*DependentLoadFlags:[ \t]*(.*)$", output, re.MULTILINE)
    if len(flags) != 1 or not re.fullmatch(r"0[xX][0-9a-fA-F]+", flags[0].strip()):
        errors.append("expected exactly one numeric DependentLoadFlags field")
    elif int(flags[0], 16) != 0x800:
        errors.append("DependentLoadFlags must equal 0x800 (System32 only)")
    return imports, flags, errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--llvm-readobj", help="Path to LLVM's llvm-readobj executable")
    args = parser.parse_args()
    try:
        if not args.binary.is_file():
            raise ValueError(f"Binary does not exist: {args.binary}")
        result = subprocess.run(
            [
                llvm_readobj(args.llvm_readobj),
                "--coff-imports",
                "--coff-load-config",
                str(args.binary.resolve()),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    imports, flags, errors = inspect(result.stdout)
    print(f"DLL imports: {', '.join(imports) or '<none found>'}", flush=True)
    print(f"DependentLoadFlags: {', '.join(flags) or '<none found>'}", flush=True)
    if result.returncode:
        errors.append(f"llvm-readobj exited {result.returncode}: {result.stderr.strip()}")
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print("Helper runtime verified: no VC redistributable imports; System32-only dependent DLL loading.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
