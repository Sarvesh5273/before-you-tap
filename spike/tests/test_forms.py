"""Tests for the Form_Inspector (D3, task 3.2). Requirements 5.1-5.10.

Local fixtures only (``spike/tests/fixtures/html/forms_*.html``). The socket
guard is installed; the inspector only parses strings.
"""
import os
import unittest

from spike.byt_spike import forms
from spike.byt_spike.forms import SensitiveField, extract_fields, tokenize
from spike.tests import net_guard

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "html")


def setUpModule():
    net_guard.install()
    net_guard.reset_attempts()


def tearDownModule():
    assert net_guard.attempts == [], net_guard.attempts
    net_guard.uninstall()


def fixture(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as fh:
        return fh.read()


def summary(findings):
    return [(f.element_index, f.category, f.rule) for f in findings]


class PasswordTests(unittest.TestCase):
    def test_password_fixture(self):
        found = extract_fields(fixture("forms_password.html"))
        self.assertEqual(summary(found), [
            (1, "password", "type=password"),
            (2, "password", "autocomplete=new-password"),
        ])
        self.assertEqual(found[0].form_action, "/login")
        self.assertEqual(found[0].attributes,
                         {"id": "pw", "name": "pw", "type": "password"})

    def test_current_password_autocomplete(self):
        found = extract_fields('<input autocomplete="current-password">')
        self.assertEqual(summary(found),
                         [(0, "password", "autocomplete=current-password")])


class OtpTests(unittest.TestCase):
    def test_otp_fixture(self):
        found = extract_fields(fixture("forms_otp.html"))
        self.assertEqual(summary(found), [
            (0, "otp", "autocomplete=one-time-code"),
            (1, "otp", "name~otp"),
            (2, "otp", "label~verification code"),
            (3, "otp", "id~mfa"),
            (4, "otp", "placeholder~passcode"),
        ])
        for f in found:
            self.assertEqual(f.form_action,
                             "https://example.test/verify?step=2")


class PaymentTests(unittest.TestCase):
    def test_payment_fixture(self):
        found = extract_fields(fixture("forms_payment.html"))
        self.assertEqual(summary(found), [
            (0, "payment", "autocomplete=cc-number"),
            (1, "payment", "label~expiry"),
            (2, "payment", "name~cvv"),
            (3, "payment", "label~upi pin"),
            (4, "payment", "name~account number"),
            (5, "payment", "id~ifsc"),
            (6, "payment", "name~ccnum"),
        ])
        self.assertTrue(all(f.form_action == "/pay" for f in found))

    def test_billing_cc_autocomplete_token(self):
        found = extract_fields('<input autocomplete="billing cc-exp">')
        self.assertEqual(summary(found), [(0, "payment", "autocomplete=cc-exp")])


class BenignAndTextTests(unittest.TestCase):
    def test_benign_fields_yield_nothing(self):
        self.assertEqual(extract_fields(fixture("forms_benign.html")), [])

    def test_company_does_not_match_pan(self):
        self.assertEqual(extract_fields('<input name="company">'), [])
        self.assertEqual(extract_fields('<input name="companyPanel">'), [])
        self.assertEqual(summary(extract_fields('<input name="pan">')),
                         [(0, "payment", "name~pan")])
        self.assertEqual(summary(extract_fields('<input name="pan_no">')),
                         [(0, "payment", "name~pan")])

    def test_page_text_only_yields_nothing(self):
        # OTP, password, CVV and payment words appear only in page text,
        # an unassociated label, a script and the title.
        self.assertEqual(extract_fields(fixture("forms_text_only.html")), [])

    def test_unassociated_label_text_ignored(self):
        html = ('<label for="other">One-time password OTP</label>'
                '<input id="mine" name="x">')
        self.assertEqual(extract_fields(html), [])


class LabelAndFormTests(unittest.TestCase):
    def test_label_for_and_wrapping_label(self):
        html = ('<form action="/f">'
                '<label for="a">CVV</label><input id="a">'
                '<label>Security   Code <input name="b"></label>'
                '</form>')
        self.assertEqual(summary(extract_fields(html)), [
            (0, "payment", "label~cvv"),
            (1, "otp", "label~security code"),
        ])

    def test_label_for_after_element(self):
        html = '<input id="z"><label for="z">Card Number</label>'
        self.assertEqual(summary(extract_fields(html)),
                         [(0, "payment", "label~card number")])

    def test_wrapping_label_pointing_elsewhere_not_associated(self):
        html = '<label for="elsewhere">OTP <input name="x"></label>'
        self.assertEqual(extract_fields(html), [])

    def test_option_text_is_not_label_text(self):
        html = '<label>Choose <select name="s"><option>CVV</option></select></label>'
        self.assertEqual(extract_fields(html), [])

    def test_element_outside_form_has_no_action(self):
        found = extract_fields(fixture("forms_no_form.html"))
        self.assertEqual(summary(found), [
            (0, "password", "type=password"),
            (2, "payment", "name~cvc"),
        ])
        self.assertIsNone(found[0].form_action)
        self.assertIsNone(found[1].form_action)

    def test_attribute_names_lower_cased(self):
        found = extract_fields('<INPUT TYPE="password" Name="P">')
        self.assertEqual(found[0].attributes, {"type": "password", "name": "P"})

    def test_multiple_categories_are_separate_findings(self):
        html = '<input type="password" name="otp_pin" autocomplete="cc-csc">'
        self.assertEqual(summary(extract_fields(html)), [
            (0, "password", "type=password"),
            (0, "otp", "name~otp"),
            (0, "payment", "autocomplete=cc-csc"),
        ])


class DeterminismAndScopeTests(unittest.TestCase):
    def test_repeated_extraction_identical(self):
        for name in ("forms_password.html", "forms_otp.html",
                     "forms_payment.html", "forms_no_form.html"):
            html = fixture(name)
            first = extract_fields(html)
            self.assertTrue(first)
            for _ in range(5):
                self.assertEqual(extract_fields(html), first)

    def test_findings_are_sensitive_fields(self):
        for f in extract_fields(fixture("forms_payment.html")):
            self.assertIsInstance(f, SensitiveField)
            self.assertIn(f.category, forms.CATEGORIES)

    def test_no_fraud_or_safety_wording_in_rules(self):
        banned = ("fraud", "phish", "malicious", "safe", "clean", "verified")
        for name in ("forms_password.html", "forms_otp.html",
                     "forms_payment.html", "forms_no_form.html"):
            for f in extract_fields(fixture(name)):
                for word in banned:
                    self.assertNotIn(word, f.rule.lower())

    def test_rejects_non_string(self):
        with self.assertRaises(TypeError):
            extract_fields(b"<input type=password>")


class TokenizeTests(unittest.TestCase):
    def test_tokenize(self):
        self.assertEqual(tokenize("cardNumber"), ("card", "number"))
        self.assertEqual(tokenize("OTPCode"), ("otp", "code"))
        self.assertEqual(tokenize("card_no-2"), ("card", "no", "2"))
        self.assertEqual(tokenize("cvv2"), ("cvv", "2"))
        self.assertEqual(tokenize("MM / YY"), ("mm", "yy"))
        self.assertEqual(tokenize(None), ())


if __name__ == "__main__":
    unittest.main()
