#!/usr/bin/env python3
"""Check a channel's actual release APK with Android SDK Build Tools on PATH."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import zipfile


def require(value, message):
    if not value:
        raise SystemExit(message)


def output(*command):
    return subprocess.check_output(command, text=True)


def verify(args):
    apk = args.apk
    alpha = args.channel == "alpha"
    product = "flywat" if alpha else "flyw8t"
    package = f"us.spillerstech.{product}.support"
    host = args.host or f"{product}.spillerstech.us"
    version, code = ("0.1.2", 3) if alpha else ("0.5.0", 5)
    require(apk.is_file() and apk.stat().st_size <= 96 * 1024 * 1024, "Bad APK size")
    digest = hashlib.sha256(apk.read_bytes()).hexdigest()
    if args.sha256:
        require(digest == args.sha256, "APK digest mismatch")
    output("zipalign", "-c", "-P", "16", "4", apk)
    badging = output("aapt2", "dump", "badging", apk)
    xml = output("aapt2", "dump", "xmltree", apk, "--file", "AndroidManifest.xml")
    require(f"package: name='{package}' versionCode='{code}' versionName='{version}'" in badging,
            "Wrong application ID or version")
    require(f"application-label:'{product.capitalize()} Support'" in badging, "Wrong app label")
    require("minSdkVersion:'29'" in badging and "targetSdkVersion:'36'" in badging, "Unexpected SDK")
    require("native-code: 'arm64-v8a'" in badging.splitlines(), "Expected ARM64 only")
    require("application-debuggable" not in badging, "Debug build")
    require("launchable-activity: name='us.spillerstech.flywat.support.MainActivity'" in badging,
            "Wrong launcher activity")
    permissions = set(re.findall(r"^uses-permission[^:]*: name='([^']+)'", badging, re.M))
    allowed = {"INTERNET", "ACCESS_NETWORK_STATE", "FOREGROUND_SERVICE",
               "FOREGROUND_SERVICE_MEDIA_PROJECTION", "POST_NOTIFICATIONS"}
    require(permissions == {"android.permission." + name for name in allowed}, "Permission drift")

    def values(attribute):
        return re.findall(r"android:" + attribute + r"\(0x[0-9a-fA-F]+\)=([^\s]+)", xml)

    for attr, expected in {
        "allowBackup": "false", "usesCleartextTraffic": "false", "autoVerify": "true",
        "scheme": '"https"', "host": f'"{host}"', "path": '"/mobile/join"',
    }.items():
        require(values(attr) == [expected], f"Unexpected manifest field {attr}")
    require(not re.search(r"android:path(?:Prefix|Pattern|Suffix|AdvancedPattern)\(", xml),
            "App link path is too broad")
    with zipfile.ZipFile(apk) as z:
        dex = [name for name in z.namelist() if re.fullmatch(r"classes\d*\.dex", name)]
        require(any(f"https://{host}".encode() in z.read(name) for name in dex),
                "Compiled API origin missing")
    if args.candidate:
        # The screen-sharing notification keeps its own monochrome drawable.
        resources = output("aapt2", "dump", "resources", apk)
        icons = dict(re.findall(r"resource (0x[0-9a-f]+) ((?:mipmap|drawable)/\w+)", resources))
        launcher = "drawable/screen" if alpha else "mipmap/lookout"
        require([icons.get(ref.removeprefix("@")) for ref in values("icon")] == [launcher],
                "Wrong launcher icon for channel")
        require("drawable/screen" in icons.values(), "Missing sharing notification drawable")
        artwork = {"mipmap/lookout", "drawable/lookout_art"}
        require(artwork.intersection(icons.values()) == (set() if alpha else artwork),
                "Wrong Lookout resources for channel")
        require(subprocess.run(["apksigner", "verify", apk], capture_output=True).returncode != 0,
                "Build candidate unexpectedly signed")
        print("Unsigned build check only. Do not distribute.")
    else:
        expected = args.signer.lower().replace(":", "")
        require(re.fullmatch(r"[0-9a-f]{64}", expected), "Supply the approved certificate SHA-256")
        verification = output("apksigner", "verify", "--verbose", "--print-certs", apk)
        require("Number of signers: 1" in verification, "Unexpected signer count")
        require(re.search(r"Verified using v3 scheme .*: true", verification), "Missing v3 signature")
        require(f"Signer #1 certificate SHA-256 digest: {expected}" in verification,
                "Signer fingerprint mismatch")
        print("Signed APK matches the approved certificate")
    print(f"{package} {version} ({code}), {host}, SHA-256 {digest}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("--channel", choices=("alpha", "production"), required=True)
    parser.add_argument("--host", help="Override the default channel hostname for self-hosting")
    parser.add_argument("--sha256", help="Expected file digest, lowercase hex")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--candidate", action="store_true", help="Check an unsigned CI build")
    mode.add_argument("--signer", help="Verify a signed APK against a trusted certificate fingerprint")
    verify(parser.parse_args())
