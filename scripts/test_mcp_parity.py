"""Negative and positive release-gate fixtures. Never rewrite the checked-in inventory."""
from copy import deepcopy
import unittest

from mcp_parity import ROOT, current, surface, validate
from mcp_ratchet import compare, fingerprint, read


class ContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = current(ROOT)
        cls.actual = surface(ROOT)

    def setUp(self):
        self.candidate = deepcopy(self.base)
        self.ops, self.contract, self.signals = self.candidate

    def test_inventory(self):
        validate(self.candidate, self.actual)
        compare(self.base, self.candidate)

    def test_unmapped_action(self):
        with self.assertRaisesRegex(ValueError, "unmapped.*POST /preview"):
            validate(self.candidate, {**self.actual, "POST /preview": "preview"})

    def test_stale_field(self):
        field = next(k for k in self.actual if k.startswith("field:"))
        with self.assertRaisesRegex(ValueError, "changed registration"):
            validate(self.candidate, {**self.actual, field: "nullable"})

    def test_duplicates(self):
        with self.assertRaisesRegex(ValueError, "duplicate operation"):
            read(['[{"id":"same"},{"id":"same"}]', '{}', '{}'])
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            read(['[]', '{"tools":1,"tools":2}', '{}'])

    def test_orphan(self):
        self.ops["orphan"] = dict(self.ops["devices.list"], id="orphan")
        with self.assertRaisesRegex(ValueError, "orphan operations"):
            validate(self.candidate, self.actual)

    def test_removed_tool(self):
        del self.contract["tools"]["device_list"]
        with self.assertRaisesRegex(ValueError, "removed covered tool"):
            compare(self.base, self.candidate)

    def test_query_removed_even_when_mapping_changed(self):
        del self.contract["tools"]["device_list"]["inputSchema"]["properties"]["query"]
        self.ops["devices.list"]["fields"] = []
        with self.assertRaisesRegex(ValueError, r"changed device_list.query"):
            compare(self.base, self.candidate)

    def test_query_no_longer_nullable(self):
        self.contract["tools"]["device_list"]["inputSchema"]["properties"]["query"]["type"] = "string"
        with self.assertRaisesRegex(ValueError, "changed device_list.query"):
            compare(self.base, self.candidate)

    def test_visible_to_wrong_role(self):
        self.contract["profiles"]["readonly"].append("device_system_info")
        with self.assertRaisesRegex(ValueError, "changed role visibility"):
            compare(self.base, self.candidate)

    def test_baseline_cannot_bless_its_own_new_debt(self):
        self.ops["jobs.extra"] = dict(self.ops["jobs.cancel"], id="jobs.extra")
        self.signals["POST /extra"] = ["extra", "jobs.extra"]
        with self.assertRaisesRegex(ValueError, "new MCP debt"):
            compare(self.base, self.candidate)

    def test_widened_exception(self):
        self.signals["POST /extra"] = ["extra", "internal.presentation"]
        with self.assertRaisesRegex(ValueError, "widens"):
            compare(self.base, self.candidate)

    def test_changed_gap(self):
        self.ops["jobs.cancel"]["gap"] += " and deletion"
        with self.assertRaisesRegex(ValueError, "altered gap"):
            compare(self.base, self.candidate)

    def test_downgrade(self):
        self.ops["terminal.status"].update(status="Partial", gap="lost lifecycle")
        with self.assertRaisesRegex(ValueError, "downgrade"):
            compare(self.base, self.candidate)

    def test_relabeling_existing_test_is_insufficient(self):
        self.ops["new.tool"] = dict(self.ops["terminal.status"], id="new.tool")
        with self.assertRaisesRegex(ValueError, "new call test"):
            compare(self.base, self.candidate)

    def test_approved_human_boundary_needs_prior_review_and_denial_test(self):
        key = "desktop.human-fixture"
        case = self.ops[key] = dict(self.ops["desktop.decision"], id=key, routes=[])
        self.signals["fixture:decision"] = ["participant", key]
        review = {"review": "fixture", "operation": fingerprint(case), "denial_test": case["tests"][0]}
        self.contract["boundary_reviews"] = {key: review}
        with self.assertRaisesRegex(ValueError, "prior review"):
            compare(self.base, self.candidate)
        approved = deepcopy(self.base)
        approved[1]["boundary_reviews"] = deepcopy(self.contract["boundary_reviews"])
        validate(self.candidate, {**self.actual, "fixture:decision": "participant"})
        compare(approved, self.candidate)
        approved[1]["boundary_reviews"][key]["denial_test"] = "absent"
        with self.assertRaisesRegex(ValueError, "reviewed denial test"):
            compare(approved, self.candidate)

    def test_retire_gap_with_real_discovered_tool_and_test(self):
        prior = deepcopy(self.base)
        prior[0]["terminal.status"].update(status="Missing", tool=None, fields=[], tests=[],
                                          gap="No status", verified=False)
        del prior[1]["tools"]["device_terminal_status"]
        for names in prior[1]["profiles"].values():
            if "device_terminal_status" in names:
                names.remove("device_terminal_status")
        for row in prior[0].values():
            row["tests"] = [t for t in row["tests"] if not t.endswith("#stdio_mcp_parity")]
        validate(self.candidate, self.actual)
        compare(prior, self.candidate)


if __name__ == "__main__":
    unittest.main()
