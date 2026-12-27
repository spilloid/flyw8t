"""Offline usage checks. Run python3 -m unittest discover -s scripts -p test_turn_usage.py."""
import contextlib
import datetime as dt
import io
import json
import unittest
from unittest.mock import patch

import check_turn_usage as usage


def fixture(value):
    return {"data": {"viewer": {"accounts": [
        {"callsTurnUsageAdaptiveGroups": [{"sum": {"egressBytes": value}}]},
    ]}}, "errors": None}


class MonitorTests(unittest.TestCase):
    def test_rolling_31_days_and_exact_boundary(self):
        for total, alert in [(0, False), (499_999_999_999, False), (500_000_000_000, True)]:
            with patch.object(usage, "fetch", return_value=fixture(total)):
                result = usage.cloudflare(500, dt.date(2027, 1, 2))
                self.assertEqual(result["from_utc"], "2026-12-03")
                self.assertEqual(result["alert"], alert)
                self.assertFalse(result["billing_cap"])
                self.assertFalse(result["includes_sfu"])

    def test_missing_partial_or_impossible_totals_fail(self):
        empty = fixture(0)
        empty["data"]["viewer"]["accounts"][0]["callsTurnUsageAdaptiveGroups"] = []
        for bad in [empty, {**fixture(0), "errors": [{"message": "private"}]},
                    fixture(-1), fixture(True), fixture("0"), fixture(None), fixture(float("nan"))]:
            with self.assertRaises(usage.Unavailable):
                usage.egress(bad)

    def test_fixed_endpoint_and_no_redirect_or_secret_output(self):
        token = "test-only-private-token"
        account = "a" * 32
        with patch.dict(usage.os.environ, {"CLOUDFLARE_ACCOUNT_ID": account,
                                          "CLOUDFLARE_ANALYTICS_TOKEN": token}), \
             patch.object(usage.http.client, "HTTPSConnection") as client:
            conn = client.return_value
            response = conn.getresponse.return_value
            for status, body, code in [
                (302, b"", 2), (403, token.encode(), 2), (200, b"X" * 65537, 2),
                (200, json.dumps({"errors": [{"message": token}]}).encode(), 2),
                (200, json.dumps(fixture(100)).encode(), 0),
                (200, json.dumps(fixture(501_000_000_000)).encode(), 1),
            ]:
                response.status = status
                response.read.return_value = body
                output = io.StringIO()
                conn.reset_mock()
                with contextlib.redirect_stderr(output), contextlib.redirect_stdout(output):
                    self.assertEqual(usage.main(["cloudflare"]), code)
                client.assert_called_with("api.cloudflare.com", timeout=8)
                conn.request.assert_called_once()
                self.assertEqual(conn.request.call_args.args[:2], ("POST", "/client/v4/graphql"))
                query = json.loads(conn.request.call_args.args[2])["query"]
                self.assertIn("callsTurnUsageAdaptiveGroups", query)
                self.assertNotIn("dimensions", query)
                self.assertNotIn(token, output.getvalue())
                self.assertNotIn(account, output.getvalue())
                conn.close.assert_called_once()

    def test_coturn_alerts_and_malformed_input(self):
        for allocations, drops, alert in [(2, 0, False), (6, 0, True), (0, 1, True)]:
            sample = (f"allocations={allocations} finished_rx_bytes=300 "
                      f"finished_tx_bytes=207 dropped={drops}\n")
            self.assertEqual(usage.coturn(sample, 6, 1)["alert"], alert)
        for bad in ["", "allocations=2", sample * 2, sample + "unexpected"]:
            with self.assertRaises(usage.Unavailable):
                usage.coturn(bad, 6, 1)

    def test_invalid_settings_never_send(self):
        with patch.object(usage.http.client, "HTTPSConnection") as conn, \
             patch.dict(usage.os.environ, {}, clear=True), contextlib.redirect_stderr(io.StringIO()):
            for args in [[], ["--alert-gb", "0"], ["--alert-gb", "1000"]]:
                self.assertEqual(usage.main(["cloudflare", *args]), 2)
            conn.assert_not_called()


if __name__ == "__main__":
    unittest.main()
