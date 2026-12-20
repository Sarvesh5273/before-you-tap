"""D6 preflight: a render with provider HTTP 500 and no output is blocked.

Before this fix ``map_case`` read the HTTP status only from RenderEvidence,
which does not exist when the run has no output, so the case fell through to
``provider_error``. The output must stay empty: nothing is invented.

Mock only; socket guard installed; nothing here is live evidence.
"""
import json
import os
import unittest
from decimal import Decimal

from spike import validate as V
from spike.byt_spike import states
from spike.byt_spike.monid_adapter import RunRecord
from spike.byt_spike.transport import HttpResult
from spike.tests import net_guard
from spike.tests.report_scenario import ipinfo
from spike.tests.test_artifact_fetch import run_linked
from spike.tests.test_validate_cli import LOGIN_HTML, CliBase, inspect_ok


def setUpModule():
    net_guard.install()


def tearDownModule():
    net_guard.uninstall()


def failed_500(n):
    return HttpResult(200, json={
        "runId": "01JFAKE%019d" % n, "status": "FAILED",
        "providerResponse": {"httpStatus": 500},
        "price": {"type": "PER_CALL", "currency": "USD", "amount": Decimal("0.001")},
        "cost": None})


class MapCaseUnitTests(unittest.TestCase):
    def test_500_without_render_is_blocked(self):
        cr = states.map_case(None, None, None, None, case="C1-telstra",
                             failure="provider_error", provider_http_status=500)
        self.assertEqual((cr.status, cr.unavailable_reason), ("unavailable", "blocked"))
        self.assertIsNone(cr.fields)
        self.assertEqual(cr.form_extraction, "not performed")
        self.assertFalse(cr.capture_success)

    def test_4xx_without_render_is_blocked(self):
        cr = states.map_case(None, None, None, None, failure="provider_error",
                             provider_http_status=403)
        self.assertEqual(cr.unavailable_reason, "blocked")

    def test_no_provider_status_stays_provider_error(self):
        cr = states.map_case(None, None, None, None, failure="provider_error",
                             provider_http_status=None)
        self.assertEqual(cr.unavailable_reason, "provider_error")

    def test_non_int_status_ignored(self):
        cr = states.map_case(None, None, None, None, failure="provider_error",
                             provider_http_status="500")
        self.assertEqual(cr.unavailable_reason, "provider_error")

    def test_timeout_still_wins(self):
        cr = states.map_case(None, None, None, None, failure="timeout",
                             provider_http_status=500)
        self.assertEqual(cr.unavailable_reason, "timeout")

    def test_gate_still_wins(self):
        cr = states.map_case("cap_exceeded", None, None, None, provider_http_status=500)
        self.assertEqual(cr.unavailable_reason, "cap_exceeded")


class ClassifyTests(unittest.TestCase):
    def test_classify_passes_provider_status_and_keeps_output_empty(self):
        recs = []
        for role in ("lookup-pre", "render", "lookup-post"):
            r = RunRecord("B1/C1-telstra/%s" % role, role, "id-" + role, {})
            r.request_sent_at = r.response_received_at = "2026-12-19T17:00:00Z"
            recs.append(r)
        ren = recs[1]
        ren.monid_status, ren.provider_http_status = "FAILED", 500
        ren.failure, ren.failure_detail = "provider_error", "monid status FAILED, provider HTTP 500"
        ren.output = None
        cases = V.classify(recs)
        c1 = [c for c in cases if c.case == "C1-telstra"][0]
        self.assertEqual((c1.status, c1.unavailable_reason), ("unavailable", "blocked"))
        self.assertIsNone(ren.output)


class EndToEndTests(CliBase):
    def test_run_maps_500_no_output_to_blocked(self):
        self.write_auth()
        self.make_ledger()
        for i, r in enumerate(self.manifest.requests):
            self.transport.script("POST", "/v1/inspect", inspect_ok())
            if r.id == "B1/C1-telstra/render":
                self.transport.script("POST", "/v1/run", failed_500(i + 1))
            elif r.role == "render":
                self.transport.script("POST", "/v1/run", run_linked(LOGIN_HTML, i + 1))
            else:
                self.transport.script("POST", "/v1/run", run_linked(ipinfo("IN"), i + 1))
        self.assertEqual(self.main("run"), 0)
        self.assertEqual(len(self.transport.calls_to("POST", "/v1/run")), 9)
        name, rep = self.report()
        c1 = [c for c in rep["cases"] if c["case"] == "C1-telstra"][0]
        self.assertEqual((c1["status"], c1["unavailable_reason"]), ("unavailable", "blocked"))
        self.assertEqual(c1["form_extraction"], "not performed")
        req = [r for r in rep["requests"] if r["request_id"] == "B1/C1-telstra/render"][0]
        self.assertEqual(req["charge"], "unknown")       # null cost not invented as 0
        # No capture record or quarantined file invented for the empty output.
        self.assertNotIn("B1/C1-telstra/render",
                         [c.get("request_id") for c in rep.get("captures", [])])
        q = os.path.join(self.root, name, "quarantine")
        names = os.listdir(q) if os.path.isdir(q) else []
        self.assertFalse([n for n in names if n.startswith("B1__C1-telstra__render")])
        # The other two cases are unaffected.
        others = {c["case"]: c["status"] for c in rep["cases"] if c["case"] != "C1-telstra"}
        self.assertEqual(set(others.values()), {"evidence_captured"})
        with open(os.path.join(self.root, name, "report.json")) as f:
            self.assertNotIn('"provider_error"', json.dumps(
                [c for c in json.load(f)["cases"] if c["case"] == "C1-telstra"]))


if __name__ == "__main__":
    unittest.main()
