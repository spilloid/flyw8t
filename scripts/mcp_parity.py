"""Check production surfaces, mapped operations and stdio contract. Render only Markdown."""
import argparse
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path
import re

from mcp_ratchet import BOUNDARIES, DEBT, compare, current, require, trusted
from mcp_surface import surface

ROOT = Path(__file__).resolve().parents[1]
STATES = ("Equivalent", "Partial", "Handoff", "Missing", "Human-required", "Internal")
PROFILES = {"admin", "technician", "read", "readonly", "jobs", "screenshot"}
STDIO = "crates/flyw8t-server/tests/mcp_parity.rs"
SCREEN = "crates/flyw8t-server/tests/support_browser/screenshot.rs"


@lru_cache(None)
def source(path):
    require(path.startswith("crates/") and ".." not in Path(path).parts, f"bad path {path}")
    return (ROOT / path).read_text()


def dispatch():
    device = source("crates/flyw8t-mcp/src/device.rs").split("fn name(self)")[1].split("fn schema")[0]
    direct = source("crates/flyw8t-mcp/src/main.rs").split('"tools/call" =>')[1].split("#[cfg(test)]")[0]
    names = re.findall(r'Self::\w+\s*=>\s*"(\w+)"', device)
    names += re.findall(r'Some\("([a-z]\w+)"\)\s*=>', direct)
    require(names and len(names) == len(set(names)), "empty or duplicate tool dispatch")
    return set(names)


def validate(snapshot, actual):
    ops, contract, signals = snapshot
    tools, profiles = contract["tools"], contract["profiles"]
    require(set(profiles) == PROFILES, "unexercised discovery profiles")
    discovered = set()
    for profile, names in profiles.items():
        require(names and len(set(names)) == len(names), f"empty or duplicate tools for {profile}")
        discovered.update(names)
    require(discovered == set(tools) == dispatch(), "discovery, schema and dispatch differ")
    require(bool(actual), "empty product inventory")
    require(actual.keys() == signals.keys(),
            f"unmapped or stale product actions {sorted(actual.keys() ^ signals.keys())[:10]}")
    routes = defaultdict(set)
    for key, record in signals.items():
        signature, *owners = record
        require(signature == actual[key], f"changed registration or field {key}")
        require(owners and len(set(owners)) == len(owners) and set(owners) <= ops.keys(),
                f"missing, duplicate or orphan owner for {key}")
        if re.match(r"^[A-Z]+ /", key):
            for owner in owners:
                routes[owner].add(key)

    owners = {owner for record in signals.values() for owner in record[1:]}
    require(owners == ops.keys(), f"orphan operations {sorted(ops.keys() - owners)}")
    mapped = set()
    for key, op in ops.items():
        status, name = op["status"], op["tool"]
        require(re.fullmatch(r"[a-z0-9.-]+", key) and status in STATES, f"bad ID or status {key}")
        require(all(op[k].strip() for k in ("area", "availability", "access", "consent", "evidence")),
                f"incomplete contract {key}")
        require(bool(op["gap"].strip()) == (status != "Equivalent"), f"undocumented gap or exclusion {key}")
        require(isinstance(op["verified"], bool), f"missing evidence flag {key}")
        require(sorted(routes[key]) == sorted(op["routes"]), f"route mappings differ for {key}")
        source(op["source"])
        for test in op["tests"]:
            path, fn = test.split("#")
            require(re.search(r"\bfn\s+" + re.escape(fn) + r"\b", source(path)), f"stale test {test}")
        if status == "Human-required":
            require(op["tests"], f"missing boundary test {key}")
        if status in BOUNDARIES or status == "Missing":
            require(name is None and not op["fields"] and not op["verified"], f"unexpected tool {key}")
            continue
        require(name in tools and tools[name]["name"] == name, f"orphan mapping {key}")
        require(sorted(op["fields"]) == sorted(tools[name]["inputSchema"]["properties"]),
                f"schema fields differ for {key}")
        mapped.add(name)
        require(status != "Equivalent" or op["verified"], f"unverified equivalence {key}")
        if op["verified"]:
            stdio = STDIO + "#stdio_mcp_parity" in op["tests"]
            browser = ("crates/flyw8t-server/tests/support_browser.rs#two_browsers_pair_consent_and_share_a_tab"
                       in op["tests"])
            quoted = re.escape('"' + name + '"')
            require((stdio and re.search(r"success\(\s*(?:&mut )?\w+,\s*" + quoted, source(STDIO))) or
                    (browser and re.search(r'"name"\s*:\s*' + quoted, source(SCREEN))),
                    f"no executable call evidence for {key}")
    require(mapped == discovered, f"orphan tools {sorted(discovered - mapped)}")


def totals(rows):
    counts = Counter(row["status"] for row in rows)
    return [*(counts[state] for state in STATES), sum(counts[s] for s in DEBT),
            sum(bool(r["tool"]) and not r["verified"] for r in rows),
            sum(not r["tests"] for r in rows)]


def table(values):
    return "| " + " | ".join(str(v).replace("|", r"\|").replace("\n", " ") for v in values) + " |"


def render(snapshot):
    ops, contract, signals = snapshot
    rows = list(ops.values())
    counts = totals(rows)
    lines = ["# MCP parity is a release invariant", "",
             "<!-- Generated by scripts/mcp_parity.py. Edit the operation inventory and contract sources. -->",
             "", f"**{counts[0]} of {counts[0] + counts[6]} executable operations are equivalent.** "
             f"{counts[6]} remain open across {len(rows)} classified operations. "
             f"{len(contract['tools'])} tools are discoverable across the tested profiles. "
             f"{len(signals)} production registrations, inputs and controls are mapped.",
             "", (ROOT / "scripts/mcp-contract.md").read_text().strip(), "",
             "## Measured coverage", "",
             "Open includes Partial, Handoff and Missing. Unverified counts mapped operations without "
             "executable call evidence. Missing rows have no call. Human-required and Internal stay outside "
             "the executable denominator. No cited test counts rows without even a product test reference. "
             "Citations include review targets outside routine Linux CI. A citation alone cannot establish "
             "MCP equivalence or platform acceptance.", ""]
    for group in ("area", "availability"):
        lines += [table([group.title(), *STATES, "Open", "Unverified", "No cited test"]), table(["---"] * 10)]
        for value in sorted({op[group] for op in rows}):
            lines.append(table([value, *totals([op for op in rows if op[group] == value])]))
        lines.extend([table(["All", *counts]), ""])
    lines.extend(["## Discovery profiles", ""])
    for profile, tools in sorted(contract["profiles"].items()):
        lines.append(f"- **{profile}** · " + ", ".join(tools))
    lines.extend(["", "## Next gaps in order", ""])
    priorities = [
        ("devices.detail", "Resolve a scoped ID and distinguish live status from the last inventory timestamp."),
        ("jobs.history", "Use a scoped device. Compare the latest jobs in order with persisted rows."),
        ("jobs.detail", "Resolve any scoped job. Compare verified, unresolved and offline evidence."),
        ("jobs.cancel", "Require jobs:run and eligibility. Prove queued cancellation and racing completion separately."),
        ("jobs.output", "Define bounded redaction first. Compare return values with stored results, including omissions."),
        ("jobs.events", "Keep the job's organization scope. Reconcile ordered dispatch, start and terminal events with the journal."),
        ("diagnostics.system-info", "Bind replay to all normalized arguments. Exercise concurrent and conflicting requests and verify attribution."),
        ("diagnostics.catalog", "Expose validated bounds and result contracts. Check all four definitions against the agent."),
        ("devices.list", "Reuse scoped search. Exercise filters, ordering and retrieval past the first page."),
        ("scripts.list", "Add a scoped library read API. Check global and assigned libraries without exposing private inputs."),
        ("audit.list", "Preserve audit visibility and redaction. Reconcile one receipt with the stored principal and decision."),
        ("desktop.outcome", "Require scoped access and endpoint receipts. Distinguish confirmed decisions, termination and silence."),
    ]
    for key, criterion in priorities:
        op = ops[key]
        if op["status"] in DEBT:
            lines.append(f"1. [{key}](../{op['source']}) · {op['gap']}. {criterion}")
    lines += ["", "## Product operations", ""]
    for area in sorted({op["area"] for op in rows}):
        lines += ["### " + area, "",
                  table(["Operation and build", "Access and consent", "Tool and fields", "Outcome and gap", "Evidence"]),
                  table(["---"] * 5)]
        for op in sorted((r for r in rows if r["area"] == area), key=lambda r: r["id"]):
            calls = "Call tested" if op["verified"] else ("Unverified" if op["tool"] else "No MCP call")
            tests = [f"[{fn}](../{path})" for path, fn in (t.split("#") for t in op["tests"])]
            tool = f"{op['tool']}({', '.join(op['fields'])})" if op["tool"] else "—"
            lines.append(table([f"[{op['id']}](../{op['source']}) · {op['availability']}",
                                op["access"] + " · " + op["consent"], tool,
                                f"**{op['status']}** · {op['evidence']}" + (" · " + op["gap"] if op["gap"] else ""),
                                " · ".join([calls, *tests])]))
        lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="HEAD")
    parser.add_argument("--render", action="store_true", help="rewrite only the readable report")
    args = parser.parse_args()
    snapshot = current(ROOT)
    validate(snapshot, surface(ROOT))
    compare(trusted(args.base, snapshot), snapshot)
    report = ROOT / "docs/mcp-parity.md"
    generated = render(snapshot)
    if args.render:
        report.write_text(generated)
    require(report.read_text() == generated, "stale docs/mcp-parity.md, run with --render")
    print(generated.splitlines()[4])
