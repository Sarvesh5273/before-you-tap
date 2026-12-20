"""Tests for MockTransport and the socket guard (Requirement 3.13)."""

import socket
import unittest
import urllib.request

from spike.byt_spike.mock_provider import MockTransport, UnscriptedCall
from spike.byt_spike.transport import HttpResult, TransportTimeout
from spike.tests import net_guard


def setUpModule():
    net_guard.install()


def tearDownModule():
    net_guard.uninstall()


class MockTransportTests(unittest.TestCase):
    def test_scripted_responses_returned_in_order(self):
        t = MockTransport()
        first, second = HttpResult(200, json={"n": 1}), HttpResult(202, json={"n": 2})
        t.script("POST", "/v1/run", first, second)
        self.assertIs(t.post_json("/v1/run", {"a": 1}, 90), first)
        self.assertIs(t.post_json("/v1/run", {"a": 2}, 90), second)
        self.assertEqual(t.pending(), {})

    def test_every_call_is_logged(self):
        t = MockTransport()
        t.script("POST", "/v1/inspect", HttpResult(200, json={}))
        t.script("GET", "/v1/runs/X", HttpResult(200, json={}))
        body = {"provider": "mrscraper"}
        t.post_json("/v1/inspect", body, 30)
        body["provider"] = "mutated-after-send"
        t.get_json("/v1/runs/X", 30)
        self.assertEqual([(c.method, c.path) for c in t.calls],
                         [("POST", "/v1/inspect"), ("GET", "/v1/runs/X")])
        self.assertEqual(t.calls[0].body, {"provider": "mrscraper"})
        self.assertIsNone(t.calls[1].body)
        self.assertTrue(all(c.at.endswith("Z") for c in t.calls))
        self.assertEqual(len(t.calls_to("POST", "/v1/inspect")), 1)

    def test_unscripted_call_raises_and_is_logged(self):
        t = MockTransport()
        with self.assertRaises(UnscriptedCall):
            t.post_json("/v1/run", {}, 90)
        t.script("POST", "/v1/run", HttpResult(200))
        t.post_json("/v1/run", {}, 90)
        with self.assertRaises(UnscriptedCall):  # queue exhausted
            t.post_json("/v1/run", {}, 90)
        self.assertEqual(len(t.calls), 3)

    def test_scripted_exception_is_raised(self):
        t = MockTransport()
        t.script("POST", "/v1/run", TransportTimeout("client timeout"))
        with self.assertRaises(TransportTimeout):
            t.post_json("/v1/run", {}, 90)
        self.assertEqual(len(t.calls), 1)


class NetGuardTests(unittest.TestCase):
    def setUp(self):
        net_guard.reset_attempts()

    def test_guard_is_installed(self):
        self.assertTrue(net_guard.is_installed())

    def test_socket_construction_raises(self):
        with self.assertRaises(net_guard.NetworkBlocked):
            socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    def test_create_connection_raises(self):
        with self.assertRaises(net_guard.NetworkBlocked):
            socket.create_connection(("api.monid.ai", 443), timeout=1)

    def test_urllib_request_raises(self):
        with self.assertRaises(Exception) as ctx:
            urllib.request.urlopen("https://api.monid.ai/v1/inspect", timeout=1)
        # urllib may wrap the error in URLError; the guard must be the root cause.
        err = ctx.exception
        reason = getattr(err, "reason", err)
        self.assertIsInstance(reason, net_guard.NetworkBlocked)
        self.assertGreaterEqual(len(net_guard.attempts), 1)

    def test_mock_transport_makes_no_socket_attempts(self):
        t = MockTransport()
        t.script("POST", "/v1/inspect", HttpResult(200, json={}))
        t.post_json("/v1/inspect", {}, 30)
        self.assertEqual(net_guard.attempts, [])


if __name__ == "__main__":
    unittest.main()
