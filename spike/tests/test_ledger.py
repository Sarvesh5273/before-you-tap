"""Unit tests for the locked Spend_Ledger (D1, task 1.1).

All tests use temporary directories. None touch artifacts/validation/.
"""

import json
import os
import shutil
import tempfile
import unittest
from decimal import Decimal
from unittest import mock

from spike.byt_spike import ledger as L

SHA = "0eea25f60a1e18c6652b879fd0d93c78e21364e5c1bc4223636f61f55fd7c68e"
LOOKUP_BODY = {"url": "https://ipinfo.io/json", "screenshot": "top",
               "geoCode": "in", "proxyCountry": "in", "timeout": 60}


def q(amount="0.001"):
    return L.Quote(amount_usd=amount, read_at="2026-12-19T00:00:00Z")


class LedgerTestBase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="byt-ledger-")
        self.path = os.path.join(self.dir, "spend-ledger.jsonl")
        self.lock = os.path.join(self.dir, "spend-ledger.lock")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def init(self):
        L.init_ledger(self.path, L.BATCH_ID, SHA)

    def open(self):
        return L.Ledger.open_locked(self.path, self.lock, L.BATCH_ID, SHA)

    def lines(self):
        with open(self.path, encoding="utf-8") as f:
            return [json.loads(l) for l in f.read().splitlines()]


class TestOpen(LedgerTestBase):
    def test_init_writes_header_and_refuses_existing(self):
        self.init()
        header = self.lines()[0]
        self.assertEqual(header["batch_id"], "BYT-SPIKE-00-B1")
        self.assertEqual(header["manifest_sha256"], SHA)
        self.assertEqual(header["cap_usd"], "0.02")
        with self.assertRaises(FileExistsError):
            self.init()

    def test_missing_file(self):
        with self.assertRaises(L.LedgerUnavailable):
            self.open()
        self.assertFalse(os.path.exists(self.path))  # open never creates the ledger

    def test_lock_held(self):
        self.init()
        first = self.open()
        try:
            with self.assertRaises(L.LedgerUnavailable) as cm:
                self.open()
            self.assertIn("lock", str(cm.exception))
        finally:
            first.close()
        self.open().close()  # released lock can be re-acquired

    def test_corrupt_json(self):
        self.init()
        with open(self.path, "a") as f:
            f.write("{not json\n")
        with self.assertRaises(L.LedgerUnavailable):
            self.open()

    def test_truncated_last_line(self):
        self.init()
        with open(self.path, "a") as f:
            f.write('{"event":"RESERVED"')
        with self.assertRaises(L.LedgerUnavailable):
            self.open()

    def test_unknown_event(self):
        self.init()
        with open(self.path, "a") as f:
            f.write('{"event":"REFUNDED","identity":"x"}\n')
        with self.assertRaises(L.LedgerUnavailable):
            self.open()

    def test_event_for_unreserved_identity(self):
        self.init()
        with open(self.path, "a") as f:
            f.write('{"event":"SENT","identity":"x","monidRunId":null}\n')
        with self.assertRaises(L.LedgerUnavailable):
            self.open()

    def test_header_mismatch(self):
        self.init()
        for batch, sha in (("OTHER", SHA), (L.BATCH_ID, "0" * 64)):
            with self.assertRaises(L.LedgerUnavailable):
                L.Ledger.open_locked(self.path, self.lock, batch, sha)

    def test_header_cap_mismatch(self):
        L.init_ledger(self.path, L.BATCH_ID, SHA, cap_usd="0.05")
        with self.assertRaises(L.LedgerUnavailable):
            self.open()

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root ignores permissions")
    def test_unreadable(self):
        self.init()
        os.chmod(self.path, 0)
        try:
            with self.assertRaises(L.LedgerUnavailable):
                self.open()
        finally:
            os.chmod(self.path, 0o600)

    def test_failed_open_releases_lock(self):
        with self.assertRaises(L.LedgerUnavailable):
            self.open()
        self.init()
        self.open().close()


class TestIdentity(unittest.TestCase):
    def ident(self, request_id, role, body=LOOKUP_BODY):
        return L.request_identity(request_id, role, "mrscraper", "/scrape/screenshot", body)

    def test_pre_and_post_lookups_are_distinct(self):
        pre = self.ident("B1/C1-telstra/lookup-pre", "lookup-pre")
        post = self.ident("B1/C1-telstra/lookup-post", "lookup-post")
        self.assertNotEqual(pre, post)

    def test_identity_is_stable_and_config_sensitive(self):
        a = self.ident("B1/C1-telstra/lookup-pre", "lookup-pre")
        self.assertEqual(a, self.ident("B1/C1-telstra/lookup-pre", "lookup-pre",
                                       dict(reversed(list(LOOKUP_BODY.items())))))
        self.assertEqual(a, self.ident("B1/C1-telstra/lookup-pre", "lookup-pre",
                                       dict(LOOKUP_BODY, url="HTTPS://IPINFO.IO:443/json")))
        self.assertNotEqual(a, self.ident("B1/C1-telstra/lookup-pre", "lookup-pre",
                                          dict(LOOKUP_BODY, screenshot="full")))
        self.assertNotEqual(a, self.ident("B1/C1-telstra/lookup-pre", "lookup-pre",
                                          dict(LOOKUP_BODY, url="https://ipinfo.io/JSON")))

    def test_path_kept_verbatim(self):
        u = "https://support-wallet-ledger-live-login-cd-five.vercel.app/ledger%20form/verify.html/"
        self.assertEqual(L.normalize_url(u), u)


class TestWrites(LedgerTestBase):
    def setUp(self):
        super().setUp()
        self.init()
        self.led = self.open()

    def tearDown(self):
        self.led.close()
        super().tearDown()

    def test_reserve_before_send_is_on_disk_and_fsynced(self):
        with mock.patch.object(L.os, "fsync", wraps=os.fsync) as fs:
            self.led.reserve("id-1", "B1/C1-telstra/lookup-pre", q())
            self.assertGreaterEqual(fs.call_count, 1)
        last = self.lines()[-1]
        self.assertEqual(last["event"], "RESERVED")
        self.assertEqual(last["identity"], "id-1")
        self.assertEqual(last["quoteUsd"], "0.001")
        self.assertTrue(self.led.has("id-1"))

    def test_duplicate_reserve_refused_and_survives_reopen(self):
        self.led.reserve("id-1", "r", q())
        with self.assertRaises(L.DuplicateIdentity):
            self.led.reserve("id-1", "r", q())
        self.led.close()
        self.led = self.open()
        self.assertTrue(self.led.has("id-1"))
        with self.assertRaises(L.DuplicateIdentity):
            self.led.reserve("id-1", "r", q())

    def test_settle_requires_existing_reservation(self):
        before = self.lines()
        with self.assertRaises(L.LedgerError):
            self.led.settle("never-reserved", L.Reported("0.001"), 200, None)
        with self.assertRaises(L.LedgerError):
            self.led.mark_sent("never-reserved", "01J0000000000000000000000")
        self.assertEqual(self.lines(), before)
        self.assertEqual(self.led.committed_spend(), Decimal("0"))

    def test_cap_formula(self):
        self.led.reserve("a", "a", q("0.001"))  # reserved only -> quote
        self.led.reserve("b", "b", q("0.002"))
        self.led.settle("b", L.Reported("0.0005"), 200, None)  # reported -> cost
        self.led.reserve("c", "c", q("0.003"))
        self.led.settle("c", L.Reported("0"), 500, "blocked")  # reported zero -> 0
        self.led.reserve("d", "d", q("0.004"))
        self.led.mark_sent("d", None)
        self.led.settle("d", L.Unreported("cost null"), None, "timeout")  # -> quote
        expected = Decimal("0.001") + Decimal("0.0005") + Decimal("0") + Decimal("0.004")
        self.assertEqual(self.led.committed_spend(), expected)
        self.assertIsInstance(self.led.committed_spend(), Decimal)
        self.led.close()
        self.led = self.open()
        self.assertEqual(self.led.committed_spend(), expected)

    def test_cap_refuses_over_limit(self):
        for i in range(20):
            self.led.reserve("id-%d" % i, "r", q("0.001"))
        self.assertEqual(self.led.committed_spend(), Decimal("0.020"))
        self.assertFalse(self.led.allows(q("0.001")))
        with self.assertRaises(L.CapExceeded):
            self.led.reserve("id-x", "r", q("0.001"))
        self.assertFalse(self.led.has("id-x"))
        self.assertTrue(self.led.allows(q("0")))

    def test_unreported_never_stored_as_zero(self):
        self.led.reserve("a", "a", q("0.001"))
        self.led.settle("a", L.Unreported("cost null"), 200, None)
        last = self.lines()[-1]
        self.assertEqual(last["cost"]["kind"], "unreported")
        self.assertNotIn("valueUsd", last["cost"])
        self.assertEqual(self.led.committed_spend(), Decimal("0.001"))

    def test_later_unreported_read_does_not_erase_reported(self):
        self.led.reserve("a", "a", q("0.001"))
        self.led.settle("a", L.Reported("0"), 403, "blocked")
        self.led.settle("a", L.Unreported("reconcile read"), None, None)
        self.assertEqual(self.led.committed_spend(), Decimal("0"))

    def test_failed_event_written_when_failure_given(self):
        self.led.reserve("a", "a", q())
        self.led.settle("a", L.Unreported(), None, "timeout")
        self.assertEqual(self.lines()[-1]["event"], "FAILED")
        self.led.reserve("b", "b", q())
        self.led.settle("b", L.Reported("0.001"), 200, None)
        self.assertEqual(self.lines()[-1]["event"], "SETTLED")

    def test_floats_rejected(self):
        with self.assertRaises(ValueError):
            L.Quote(amount_usd=0.001)
        with self.assertRaises(ValueError):
            L.Reported(0.001)

    def test_closed_ledger_refuses_writes(self):
        self.led.close()
        with self.assertRaises(L.LedgerError):
            self.led.reserve("a", "a", q())


if __name__ == "__main__":
    unittest.main()
