"""Configure an unsigned private copy. No account, signing or network access."""
import os
from pathlib import Path
import plistlib
import re
import sys


def main():
    root = Path(sys.argv[1])
    host = os.environ["FLYWAT_HOST"]
    app = os.environ["FLYWAT_BUNDLE"]
    prefix = os.environ["FLYWAT_PREFIX"].rstrip(".")
    if not re.fullmatch(r"[A-Z0-9]{10}", prefix):
        raise SystemExit("Expected a ten-character application identifier prefix.")
    for value in (host, app):
        labels = value.split(".")
        if len(value) > 240 or len(labels) < 2 or not all(
            re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
            for label in labels
        ):
            raise SystemExit("Expected a DNS hostname and a reverse DNS bundle identifier.")
    changes = []
    for bundle, suffix in [(root, ""), (root / "PlugIns/Broadcast.appex", ".broadcast")]:
        if (bundle / "_CodeSignature").exists() or (bundle / "embedded.mobileprovision").exists():
            raise SystemExit("Use a clean unsigned copy.")
        path = bundle / "Info.plist"
        info = plistlib.loads(path.read_bytes())
        if info["CFBundleIdentifier"] != "org.example.flywatpersonal" + suffix:
            raise SystemExit("Unexpected input. Use the unconfigured Flywat Personal artifact.")
        info.update(FlywatHandoff=f"{prefix}.{app}.handoff", FlywatHost=host, FlywatBundle=app, CFBundleIdentifier=app + suffix)
        changes.append((path, plistlib.dumps(info, fmt=plistlib.FMT_BINARY)))
    for path, contents in changes:
        path.write_bytes(contents)


if __name__ == "__main__":
    main()
