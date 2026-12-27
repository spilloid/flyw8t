#!/usr/bin/env python3
"""Stage and validate a signed Android participant against reviewed public pins."""
import argparse
from hashlib import sha256
from http.client import HTTPSConnection
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
REPO = "spilloid/flyw8t"
BASE = f"repos/{REPO}"
PIN = json.loads((HERE / "production-apk.json").read_bytes())
TAG = PIN["tag"]
NAME = PIN["name"]
SIZE = PIN["size"]
DIGEST = PIN["sha256"]


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def api(path, *options):
    return subprocess.check_output(
        ["gh", "api", "--hostname", "github.com", f"{BASE}/{path}", *options],
        stdin=subprocess.DEVNULL,
    )


def releases():
    pages = json.loads(api("releases?per_page=100", "--paginate", "--slurp"))
    return [r for page in pages for r in page if r["tag_name"] == TAG]


def require_no_tag():
    refs = json.loads(api(f"git/matching-refs/tags/{TAG}"))
    require(all(r["ref"] != f"refs/tags/{TAG}" for r in refs), "Tag already exists")


def draft(draft_id):
    require(type(draft_id) is int and draft_id > 0, "Missing draft ID")
    release = json.loads(api(f"releases/{draft_id}"))
    require(release["id"] == draft_id and release["draft"] is True
            and release["tag_name"] == TAG and release["published_at"] is None,
            "Expected the unpublished draft for the pinned tag")
    return release


def assets(release):
    files = {a["name"]: a for a in release["assets"]}
    require(len(files) == len(release["assets"]), "Duplicate draft asset name")
    package = files.get(NAME)
    require(package and package["state"] == "uploaded" and package["size"] == SIZE
            and package["digest"] == f"sha256:{DIGEST}", "Draft package differs from pin")
    return files


def verified(data):
    require(len(data) == SIZE and sha256(data).hexdigest() == DIGEST, "APK differs from pin")
    return data


def download(release):
    asset_id = assets(release)[NAME]["id"]
    return verified(api(f"releases/assets/{asset_id}", "-H", "Accept: application/octet-stream"))


def stage():
    require(PIN["draft_id"] is None, "A draft is already pinned")
    data = verified(sys.stdin.buffer.read(SIZE + 1))
    require(not releases(), "Release or draft already exists")
    require_no_tag()
    created = json.loads(api("releases", "-X", "POST", "-f", f"tag_name={TAG}",
                             "-f", f"name=Flyw8t {TAG}", "-F", "draft=true"))
    draft_id = created["id"]
    release = draft(draft_id)
    print(f"New draft ID {draft_id}. Review it before committing the ID.", flush=True)
    host = "uploads.github.com"
    path = f"/{BASE}/releases/{draft_id}/assets"
    require(not release["assets"] and release["upload_url"] == f"https://{host}{path}{{?name,label}}",
            "Unexpected draft or upload endpoint")
    # No token in process arguments, worker environment, or a redirected request.
    token = subprocess.check_output(["gh", "auth", "token", "--hostname", "github.com"],
                                    text=True, stdin=subprocess.DEVNULL).strip()
    connection = HTTPSConnection(host, timeout=120)
    try:
        connection.request("POST", f"{path}?name={NAME}", body=data, headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/vnd.android.package-archive",
            "Content-Length": str(SIZE),
            "User-Agent": "Flyw8t-release",
        })
        response = connection.getresponse()
        require(response.status == 201, f"Upload failed (HTTP {response.status}). Review draft.")
    finally:
        connection.close()
    require(download(draft(draft_id)) == data, "Uploaded bytes changed")
    require_no_tag()
    require([(r["id"], r["draft"]) for r in releases()] == [(draft_id, True)],
            "Draft state changed")
    print(f"Verified {NAME} in unpublished draft {draft_id}. Tag absent.")


def check(directory):
    release = draft(PIN["draft_id"])
    files = assets(release)
    paths = {p.name: p for p in directory.iterdir()}
    require("SHA256SUMS" in paths and paths.keys() == files.keys(), "Draft inventory differs")
    for name, path in paths.items():
        asset = files[name]
        require(path.is_file() and not path.is_symlink() and asset["state"] == "uploaded"
                and asset["size"] == path.stat().st_size
                and asset["digest"] == "sha256:" + sha256(path.read_bytes()).hexdigest(),
                f"Draft asset mismatch for {name}")
    require([(r["id"], r["draft"]) for r in releases()] == [(release["id"], True)],
            "Conflicting draft or release")
    print("All draft files match the verified distribution")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("stage", "fetch", "verify", "check"))
    parser.add_argument("tag")
    parser.add_argument("directory", type=Path, nargs="?")
    args = parser.parse_args()
    require(re.fullmatch(r"v\d+\.\d+\.\d+", TAG) and args.tag == TAG, "Release tag mismatch")
    require(NAME == f"flyw8t-support-{TAG}-arm64-v8a.apk"
            and 0 < SIZE <= 96 * 1024 * 1024 and re.fullmatch("[0-9a-f]{64}", DIGEST),
            "Invalid package metadata")
    if args.mode == "stage":
        require(args.directory is None, "Pipe the signed APK to stdin")
        return stage()
    require(args.directory is not None, "Supply the release directory")
    path = args.directory / NAME
    if args.mode == "fetch":
        data = download(draft(PIN["draft_id"]))
        args.directory.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as output:
            output.write(data)
        print(f"Fetched {NAME} from pinned draft. SHA-256 verified.")
    elif args.mode == "verify":
        subprocess.run([sys.executable, HERE / "verify-apk.py", "--channel", "production",
                        "--signer", PIN["signer_sha256"], "--sha256", DIGEST, path], check=True)
    else:
        check(args.directory)


if __name__ == "__main__":
    main()
