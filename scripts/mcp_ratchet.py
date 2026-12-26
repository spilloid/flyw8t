"""Compare the release contract with trusted Git objects, never a PR's debt count.

This module is deliberately standalone. CI runs the base copy in isolated Python
before building code from the candidate. No Git writes or network requests.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

FILES = ("docs/mcp-operations.json", "docs/mcp-parity-contract.json", "docs/mcp-surface.json")
DEBT = {"Missing", "Partial", "Handoff"}
BOUNDARIES = {"Human-required", "Internal"}
# Pin only the inaugural inventory, for an existing base with no parity files.
# Do not update for later changes. Once present, the base files always win.
INITIAL = "a7c779a86e8da65593915e569e52aef90b2b5c93e2b31e35d30e61b01eb4f86b"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key {key}")
        result[key] = value
    return result


def read(data):
    ops, contract, signals = (json.loads(raw, object_pairs_hook=unique) for raw in data)
    indexed = {}
    for op in ops:
        key = op["id"]
        require(key not in indexed, f"duplicate operation {key}")
        indexed[key] = op
    return indexed, contract, signals


def current(root):
    return read((root / path).read_bytes() for path in FILES)


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def trusted(ref, candidate):
    def git(*args):
        return subprocess.check_output(["git", *args])

    oid = git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()
    present = git("ls-tree", "--name-only", oid, "--", *FILES).splitlines()
    if not present:
        # A single PR may contain the initial audit and later remediation.
        revisions = git("log", "--reverse", "--format=%H", "--diff-filter=A",
                        "HEAD", "--", FILES[0]).decode().splitlines()
        initial = (read(git("show", f"{revisions[0]}:{path}") for path in FILES)
                   if revisions else candidate)
        require(fingerprint(initial) == INITIAL, "base has no inventory and initial contract differs")
        print("MCP parity bootstrap, pinned initial contract verified against", oid)
        return initial
    require(len(present) == len(FILES), "trusted base has an incomplete parity contract")
    print("MCP parity trusted base", oid)
    return read(git("show", f"{oid}:{path}") for path in FILES)


def compare(base, candidate):
    old, before, sources = base
    new, after, signals = candidate
    approvals = before.get("boundary_reviews", {})
    covered = {test for op in old.values() for test in op["tests"]}

    def new_call(row):
        return any(test.startswith(("crates/flyw8t-server/tests/mcp_parity.rs#",
                                    "crates/flyw8t-server/tests/support_browser"))
                   for test in set(row["tests"]) - covered)

    for key, op in old.items():
        require(key in new, f"removed operation {key}, retain its stable ID")
        row = new[key]
        require(not op["verified"] or row["verified"], f"lost call evidence for {key}")
        if op["tool"]:
            require(row["tool"] == op["tool"], f"removed or reassigned tool for {key}")
        if row["status"] == "Equivalent":
            require(row["tool"] and row["verified"] and row["tests"] and not row["gap"],
                    f"{key} requires equivalent call evidence")
            require(set(op["tests"]) <= set(row["tests"]), f"lost evidence for {key}")
            if op["status"] != "Equivalent" or any(op[k] != row[k] for k in
                    ("access", "consent", "evidence", "routes", "availability", "fields")):
                require(new_call(row), f"{key} closure or change needs a new call test")
            continue
        require(row["status"] == op["status"], f"downgrade or reclassification of {key}")
        for field in ("gap", "availability", "consent", "access", "routes", "source", "evidence"):
            require(row[field] == op[field], f"altered {field} of frozen debt or boundary {key}")
        require(set(op["tests"]) <= set(row["tests"]), f"lost evidence for {key}")

    for key in new.keys() - old.keys():
        op = new[key]
        if op["status"] == "Equivalent":
            require(new_call(op), f"{key} needs a new call test")
            continue
        require(op["status"] in BOUNDARIES, f"new MCP debt {key}")
        review = approvals.get(key, {})
        require(review.get("review") and review.get("operation") == fingerprint(op),
                f"{key} needs prior review of this exact boundary in the trusted base")
        if op["status"] == "Human-required":
            require(review.get("denial_test") in op["tests"], f"{key} lacks a reviewed denial test")

    for key, record in sources.items():
        require(key in signals, f"lost registered surface {key}")
        require(set(record[1:]) <= set(signals[key][1:]), f"removed coverage mapping for {key}")
    for key, record in signals.items():
        previous = sources.get(key, [])
        if record == previous:
            continue
        changed = set(record[1:])
        if previous and record[0] == previous[0]:
            changed -= set(previous[1:])
        for owner in changed:
            require(new[owner]["status"] == "Equivalent" or owner not in old,
                    f"uncovered change to {key} widens {owner}")
            if owner in old:
                require(new_call(new[owner]),
                        f"changed {key} requires a new call test on {owner}")

    for name, tool in before["tools"].items():
        require(name in after["tools"], f"removed covered tool {name}")
        schema = tool["inputSchema"]
        updated = after["tools"][name]["inputSchema"]
        for attr in schema.keys() - {"properties", "required"}:
            require(schema[attr] == updated.get(attr), f"changed schema constraint {name}.{attr}")
        for field, spec in schema["properties"].items():
            require(updated["properties"].get(field) == spec, f"changed {name}.{field}")
        require(set(schema.get("required", [])) == set(updated.get("required", [])),
                f"required arguments changed for {name}")
        if updated != schema:
            owners = [op for op in new.values() if op["tool"] == name]
            require(owners and all(op["status"] == "Equivalent" and
                    set(op["tests"]) - set(old.get(op["id"], {}).get("tests", [])) for op in owners),
                    f"changed schema needs equivalent call tests for {name}")
    for profile, tools in before["profiles"].items():
        require(profile in after["profiles"], f"removed discovery profile {profile}")
        known = set(after["profiles"][profile]).intersection(before["tools"])
        require(known == set(tools), f"changed role visibility for {profile}")


if __name__ == "__main__":
    snapshot = current(Path.cwd())
    compare(trusted(sys.argv[1], snapshot), snapshot)
