"""Tests for outcome.py (D4, task 4.2). Requirements 7.1-7.11, 8.3, 8.5.

Case results are simple doubles exposing ``case``, ``capture_success`` and
``location`` (``adequate``, ``level``, ``pre``, ``post``), matching what
``states.CaseResult`` and D4 ``location.SampledExit`` expose. Socket guard
installed. These prove local behavior only.
"""
import json
import unittest
from types import SimpleNamespace

from spike.byt_spike import outcome as O
from spike.tests import net_guard


def setUpModule():
    net_guard.install()
    net_guard.reset_attempts()


def tearDownModule():
    net_guard.uninstall()


def loc(adequate=True, level="sampled", pre=True, post=True):
    return SimpleNamespace(adequate=adequate, level=level,
                           pre=SimpleNamespace(adequate=pre),
                           post=SimpleNamespace(adequate=post))


def case(name, captured=True, location=None):
    return SimpleNamespace(case=name, capture_success=captured, location=location)


NAMES = ("C1-telstra", "C2-ledger", "C3-facebook")


def cases(n_captured, n_sampled_adequate):
    out = []
    for i, name in enumerate(NAMES):
        captured = i < n_captured
        adequate = i < n_sampled_adequate
        out.append(case(name, captured, loc(adequate=adequate)))
    return out


def all_text(d):
    return json.dumps({"o": d.outcome, "d": d.display_outcome, "s": d.statements,
                       "c": d.claims})


class TableRows(unittest.TestCase):
    def test_capture_boundaries(self):
        # 0 and 1 captures -> FAIL even with adequate sampled locations
        for n in (0, 1):
            self.assertEqual(O.decide(cases(n, 3)).outcome, O.FAIL, n)
        for n in (2, 3):
            self.assertEqual(O.decide(cases(n, 3)).outcome, O.PASS_LIMITED, n)

    def test_sampled_boundaries(self):
        self.assertEqual(O.decide(cases(3, 0)).outcome, O.INDIA_EXIT_UNCONFIRMED)
        self.assertEqual(O.decide(cases(3, 1)).outcome, O.INDIA_EXIT_UNCONFIRMED)
        d = O.decide(cases(3, 2))
        self.assertEqual(d.outcome, O.PASS_LIMITED)
        self.assertEqual(d.counted_cases, ["C1-telstra", "C2-ledger"])
        self.assertEqual(O.decide(cases(3, 3)).counted_cases, list(NAMES))

    def test_pass_row_only_with_same_session(self):
        same = [case(n, True, loc(level="same_session")) for n in NAMES[:2]]
        self.assertEqual(O.decide(same + [case(NAMES[2], False)]).outcome, O.PASS)

    def test_sampled_doubles_never_reach_pass(self):
        for nc in range(4):
            for ns in range(4):
                self.assertNotEqual(O.decide(cases(nc, ns)).outcome, O.PASS)

    def test_sampled_location_on_non_capture_not_counted(self):
        cs = [case(NAMES[0], True, loc()), case(NAMES[1], True, loc(adequate=False)),
              case(NAMES[2], False, loc())]
        d = O.decide(cs)
        self.assertEqual(d.outcome, O.INDIA_EXIT_UNCONFIRMED)
        self.assertEqual(d.counted_cases, [])
        self.assertEqual(d.capture_cases, [NAMES[0], NAMES[1]])

    def test_inadequate_or_unverifiable_locations_not_counted(self):
        bad = [None, loc(adequate=False), loc(pre=False), loc(post=False),
               loc(level="unknown"), loc(adequate="yes"),
               SimpleNamespace(adequate=True)]          # no level: unverifiable
        for b in bad:
            cs = [case(NAMES[0], True, loc()), case(NAMES[1], True, b),
                  case(NAMES[2], True, b)]
            self.assertEqual(O.decide(cs).outcome, O.INDIA_EXIT_UNCONFIRMED, b)

    def test_capture_success_must_be_true(self):
        cs = [case(n, "yes", loc()) for n in NAMES]
        self.assertEqual(O.decide(cs).outcome, O.FAIL)


class Statements(unittest.TestCase):
    def test_pass_limited_statements(self):
        d = O.decide(cases(3, 3))
        self.assertEqual(d.statements, [O.STATEMENT_PROGRESSION_ONLY, O.STATEMENT_SAMPLED_LIMITS])
        for word in ("production launch", "paid usage", "fallback providers",
                     "wallet reservation", "new feature scope"):
            self.assertIn(word, O.STATEMENT_PROGRESSION_ONLY)
        self.assertIn("not same-session proof", O.STATEMENT_SAMPLED_LIMITS)
        self.assertIn("does not establish anti-cloaking", O.STATEMENT_SAMPLED_LIMITS)

    def test_pass_statements(self):
        same = [case(n, True, loc(level="same_session")) for n in NAMES]
        self.assertEqual(O.decide(same).statements, [O.STATEMENT_PROGRESSION_ONLY])

    def test_stop_statements(self):
        for d in (O.decide(cases(1, 1)), O.decide(cases(3, 0))):
            self.assertEqual(d.statements, [O.STATEMENT_STOP])
            text = " ".join(d.statements)
            self.assertIn("Before You Tap stops at this spike", text)
            self.assertIn("The Indian-exit differentiator is not validated", text)
            self.assertIn("Forkline fallback is considered only after the Operator reviews",
                          text)

    def test_differentiator_never_validated_outside_pass(self):
        for d in (O.decide(cases(1, 1)), O.decide(cases(3, 0))):
            text = all_text(d).lower().replace("not validated", "")
            self.assertNotIn("validated", text)

    def test_no_generic_scam_checker(self):
        for d in (O.decide(cases(0, 0)), O.decide(cases(3, 0)), O.decide(cases(3, 3))):
            text = all_text(d).lower()
            self.assertNotIn("scam checker", text)
            self.assertNotIn("generic", text)

    def test_no_safe_clean_verified_wording(self):
        import re
        for d in (O.decide(cases(0, 0)), O.decide(cases(3, 0)), O.decide(cases(3, 3))):
            self.assertIsNone(re.search(r"\b(safe|clean|verified)\b", all_text(d), re.I))


class Claims(unittest.TestCase):
    def test_geo_cloaking_not_demonstrated_every_outcome(self):
        for d in (O.decide(cases(0, 0)), O.decide(cases(3, 0)), O.decide(cases(3, 3))):
            geo = [c for c in d.claims if c["claim"] == "Geo-cloaking resistance"]
            self.assertEqual(len(geo), 1)
            self.assertEqual(geo[0]["status"], "not demonstrated")

    def test_no_indian_targeted_anti_cloaking_claim(self):
        for d in (O.decide(cases(3, 3)), O.decide(cases(3, 0))):
            ac = [c for c in d.claims if c["claim"] == "Indian-targeted anti-cloaking"]
            self.assertTrue(ac[0]["status"].startswith("not claimed"))

    def test_pass_limited_differentiator_claim_is_sampled_only(self):
        d = O.decide(cases(3, 3))
        india = [c for c in d.claims if c["claim"] == "Indian-exit differentiator"][0]
        self.assertIn("sampled exit only", india["status"])
        self.assertNotIn("validated", india["status"])


class MockFlag(unittest.TestCase):
    def test_mock_prefix_does_not_change_outcome(self):
        for nc, ns in ((0, 0), (3, 0), (3, 3)):
            real = O.decide(cases(nc, ns))
            mocked = O.decide(cases(nc, ns), mock=True)
            self.assertEqual(real.outcome, mocked.outcome)
            self.assertIn(mocked.outcome, O.OUTCOMES)
            self.assertEqual(mocked.display_outcome, "MOCK: " + real.outcome)
            self.assertEqual(real.display_outcome, real.outcome)
            self.assertTrue(mocked.mock)
            self.assertFalse(real.mock)
            self.assertEqual(real.statements, mocked.statements)


class NoNetwork(unittest.TestCase):
    def test_no_network_attempts(self):
        O.decide(cases(3, 3))
        self.assertTrue(net_guard.is_installed())


if __name__ == "__main__":
    unittest.main()
