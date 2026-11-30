"""Advance the workspace patch version inside a private signing checkout."""

from pathlib import Path
import re
import tomllib


def main() -> None:
    manifest_path = Path("Cargo.toml")
    lock_path = Path("Cargo.lock")
    manifest = manifest_path.read_text(encoding="utf-8")
    lock = lock_path.read_text(encoding="utf-8")
    workspace = tomllib.loads(manifest)["workspace"]
    baseline = workspace["package"]["version"]
    if not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", baseline):
        raise SystemExit("Expected a stable workspace version.")
    major, minor, patch = baseline.split(".")
    candidate = f"{major}.{minor}.{int(patch) + 1}"

    version_line = f'version = "{baseline}"'
    replacement = f'version = "{candidate}"'
    header, separator, rest = manifest.partition("[workspace.package]\n")
    section, next_section, tail = rest.partition("\n[")
    if not separator or section.splitlines().count(version_line) != 1:
        raise SystemExit("Workspace package version could not be updated exactly.")
    new_manifest = header + separator + section.replace(version_line, replacement) + next_section + tail

    members = {Path(member).name for member in workspace["members"]}
    if not members or any(not name.startswith("flyw8t-") for name in members):
        raise SystemExit("Unexpected workspace package members.")
    marker = "\n[[package]]\n"
    packages = lock.split(marker)
    updated = set()
    for index, package in enumerate(packages[1:], start=1):
        name_line, _, remainder = package.partition("\n")
        match = re.fullmatch(r'name = "([^"]+)"', name_line)
        if not match or match[1] not in members:
            continue
        name = match[1]
        if name in updated or not remainder.startswith(version_line + "\n"):
            raise SystemExit(f"Unexpected lockfile version for {name}.")
        packages[index] = name_line + "\n" + replacement + remainder[len(version_line):]
        updated.add(name)
    if updated != members:
        raise SystemExit("The lockfile did not contain every workspace package.")

    manifest_path.write_text(new_manifest, encoding="utf-8", newline="\n")
    lock_path.write_text(marker.join(packages), encoding="utf-8", newline="\n")
    print(candidate)


if __name__ == "__main__":
    main()
