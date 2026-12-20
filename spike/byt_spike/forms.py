"""Form_Inspector for BYT-SPIKE-00-B1 (Requirements 5.1-5.9).

Parses a returned HTML string with ``html.parser`` and reports password, OTP
and payment fields from actual ``input``, ``select`` and ``textarea``
elements only. Nothing is executed, navigated, filled, focused, clicked or
submitted: the input is a string and the output is a list of findings.

Findings describe form structure only. Password and OTP fields also appear
on legitimate sites, so a finding is never evidence of fraud.

Sources examined per candidate element (and nothing else):
- ``type`` and ``autocomplete`` attributes
- ``name``, ``id`` and ``placeholder`` attributes
- the associated label text: every ``<label for=ID>`` whose ``for`` equals
  the element's ``id``, plus a wrapping ``<label>`` that has no ``for``
  attribute (or whose ``for`` equals the element's ``id``). Label text is
  whitespace-collapsed and lower-cased. Text inside nested ``select``,
  ``textarea``, ``script`` and ``style`` is not label text.
Page text outside an associated label is never examined.

Tokenization (whole-token matching):
1. Split camelCase boundaries (``cardNumber`` -> ``card Number``,
   ``OTPCode`` -> ``OTP Code``) and letter/digit boundaries
   (``cvv2`` -> ``cvv 2``, ``2fa`` -> ``2 fa``).
2. Lower-case.
3. Every run of non-alphanumeric characters (``_``, ``-``, ``/``, space,
   punctuation) is a separator.
A term matches when its own token sequence (produced by the same tokenizer)
appears as a contiguous run in the source's token sequence, or when that run
of whole tokens joined without separators equals the term's tokens joined
(``ccNum`` matches ``ccnum``, ``cardnumber`` matches ``Card number``). A match
never begins or ends inside a token. So ``pan`` does
not match ``company``, ``card_no`` matches ``card-no`` and ``cardNo``,
``mm/yy`` matches ``MM / YY``, and ``one-time`` matches ``One time``.

Autocomplete is a space-separated token list per the HTML standard, so
``billing cc-number`` counts as a ``cc-`` value; each autocomplete token is
compared case-insensitively.

Rule precedence within a category (the first match becomes ``rule``):
``type`` / ``autocomplete`` first, then ``name``, ``id``, ``placeholder``,
``label``; within one source, terms are tried in list order. One element may
match several categories; each category is a separate finding. Findings are
ordered by ``element_index`` (0-based position among candidate elements in
document order), then by category order password, otp, payment.
"""
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Dict, List, Optional, Tuple

CANDIDATE_TAGS = ("input", "select", "textarea")
CATEGORIES = ("password", "otp", "payment")

PASSWORD_AUTOCOMPLETE = ("current-password", "new-password")
OTP_AUTOCOMPLETE = "one-time-code"

OTP_TERMS = (
    "otp", "one-time", "one time", "verification code", "security code",
    "passcode", "2fa", "mfa", "sms code", "auth code",
)

PAYMENT_TERMS_BY_KIND = (
    ("card number", ("card number", "cardnumber", "card_no", "ccnum", "pan")),
    ("expiry", ("expiry", "expiration", "exp date", "mm/yy")),
    ("cvv", ("cvv", "cvc", "csc")),
    ("upi pin", ("upi pin", "upipin", "upi_pin")),
    ("bank account", ("account number", "acct", "account_no", "ifsc")),
)
PAYMENT_TERMS = tuple(t for _, terms in PAYMENT_TERMS_BY_KIND for t in terms)

# Text inside these elements is not label text.
_NON_LABEL_TEXT_TAGS = ("select", "textarea", "script", "style")


@dataclass(frozen=True)
class SensitiveField:
    category: str                 # "password" | "otp" | "payment"
    rule: str                     # e.g. "type=password", "label~cvv"
    attributes: Dict[str, str]    # lower-cased attribute names
    form_action: Optional[str]    # enclosing form's action, or None
    element_index: int            # position among candidate elements


_CAMEL_1 = re.compile(r"([a-z])([A-Z])")
_CAMEL_2 = re.compile(r"([A-Z]+)([A-Z][a-z])")
_ALPHA_DIGIT = re.compile(r"([A-Za-z])([0-9])|([0-9])([A-Za-z])")
_SEP = re.compile(r"[^a-z0-9]+")


def tokenize(text: Optional[str]) -> Tuple[str, ...]:
    """Split text into lower-case word tokens (see module docstring)."""
    if not text:
        return ()
    s = _CAMEL_2.sub(r"\1 \2", text)
    s = _CAMEL_1.sub(r"\1 \2", s)
    s = _ALPHA_DIGIT.sub(lambda m: " ".join(g for g in m.groups() if g), s)
    return tuple(t for t in _SEP.split(s.lower()) if t)


def _contains(haystack: Tuple[str, ...], needle: Tuple[str, ...]) -> bool:
    """True when ``needle`` matches a contiguous run of whole tokens.

    The run matches either token-for-token or when both sides joined without
    separators are equal (so ``ccNum`` matches ``ccnum`` and ``cardnumber``
    matches ``card number``). A match never starts or ends inside a token.
    """
    if not needle or not haystack:
        return False
    n = len(needle)
    for i in range(len(haystack) - n + 1):
        if haystack[i:i + n] == needle:
            return True
    target = "".join(needle)
    for i in range(len(haystack)):
        acc = ""
        for tok in haystack[i:]:
            acc += tok
            if acc == target:
                return True
            if len(acc) >= len(target):
                break
    return False


_OTP_TOKENS = tuple((t, tokenize(t)) for t in OTP_TERMS)
_PAYMENT_TOKENS = tuple((t, tokenize(t)) for t in PAYMENT_TERMS)


class _Label:
    __slots__ = ("for_id", "parts")

    def __init__(self, for_id: Optional[str]):
        self.for_id = for_id
        self.parts: List[str] = []

    def text(self) -> str:
        return " ".join("".join(self.parts).split()).lower()


class _Element:
    __slots__ = ("tag", "attributes", "form_action", "wrapping_labels")

    def __init__(self, tag, attributes, form_action, wrapping_labels):
        self.tag = tag
        self.attributes = attributes
        self.form_action = form_action
        self.wrapping_labels = wrapping_labels


class _FormParser(HTMLParser):
    """Builds the light element list and label table. Never executes anything."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.elements: List[_Element] = []
        self.labels: List[_Label] = []
        self._form_stack: List[Optional[str]] = []
        self._label_stack: List[_Label] = []
        self._non_label_depth = 0

    @staticmethod
    def _attrs(attrs) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for name, value in attrs:
            key = name.lower()
            if key not in out:  # first occurrence wins, as in browsers
                out[key] = "" if value is None else value
        return out

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        a = self._attrs(attrs)
        if tag == "form":
            self._form_stack.append(a.get("action"))
        elif tag == "label":
            label = _Label(a.get("for"))
            self.labels.append(label)
            self._label_stack.append(label)
        elif tag in CANDIDATE_TAGS:
            action = self._form_stack[-1] if self._form_stack else None
            self.elements.append(
                _Element(tag, a, action, list(self._label_stack)))
        if tag in _NON_LABEL_TEXT_TAGS:
            self._non_label_depth += 1

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        t = tag.lower()
        if t in ("form", "label") or t in _NON_LABEL_TEXT_TAGS:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "form" and self._form_stack:
            self._form_stack.pop()
        elif tag == "label" and self._label_stack:
            self._label_stack.pop()
        elif tag in _NON_LABEL_TEXT_TAGS and self._non_label_depth:
            self._non_label_depth -= 1

    def handle_data(self, data):
        if self._non_label_depth or not self._label_stack:
            return
        for label in self._label_stack:
            label.parts.append(data)


def _label_text(el: _Element, labels: List[_Label]) -> str:
    el_id = el.attributes.get("id")
    chosen: List[_Label] = []
    if el_id:
        chosen.extend(l for l in labels if l.for_id == el_id)
    for l in el.wrapping_labels:
        if (l.for_id is None or l.for_id == el_id) and l not in chosen:
            chosen.append(l)
    # keep document order of labels
    chosen.sort(key=labels.index)
    return " ".join(t for t in (l.text() for l in chosen) if t)


def _term_rule(sources, terms) -> Optional[str]:
    for source_name, tokens in sources:
        for term, term_tokens in terms:
            if _contains(tokens, term_tokens):
                return "%s~%s" % (source_name, term)
    return None


def _classify(el: _Element, label: str) -> List[Tuple[str, str]]:
    a = el.attributes
    type_ = a.get("type", "").strip().lower()
    ac_tokens = a.get("autocomplete", "").lower().split()
    sources = (
        ("name", tokenize(a.get("name"))),
        ("id", tokenize(a.get("id"))),
        ("placeholder", tokenize(a.get("placeholder"))),
        ("label", tokenize(label)),
    )
    found: List[Tuple[str, str]] = []

    if el.tag == "input" and type_ == "password":
        found.append(("password", "type=password"))
    else:
        for ac in PASSWORD_AUTOCOMPLETE:
            if ac in ac_tokens:
                found.append(("password", "autocomplete=%s" % ac))
                break

    if OTP_AUTOCOMPLETE in ac_tokens:
        found.append(("otp", "autocomplete=%s" % OTP_AUTOCOMPLETE))
    else:
        rule = _term_rule(sources, _OTP_TOKENS)
        if rule:
            found.append(("otp", rule))

    cc = next((t for t in ac_tokens if t.startswith("cc-")), None)
    if cc:
        found.append(("payment", "autocomplete=%s" % cc))
    else:
        rule = _term_rule(sources, _PAYMENT_TOKENS)
        if rule:
            found.append(("payment", rule))
    return found


def extract_fields(html: str) -> List[SensitiveField]:
    """Return Sensitive_Field findings in deterministic document order."""
    if not isinstance(html, str):
        raise TypeError("extract_fields expects an HTML string")
    parser = _FormParser()
    parser.feed(html)
    parser.close()
    findings: List[SensitiveField] = []
    for index, el in enumerate(parser.elements):
        label = _label_text(el, parser.labels)
        for category, rule in _classify(el, label):
            findings.append(SensitiveField(
                category=category,
                rule=rule,
                attributes=dict(el.attributes),
                form_action=el.form_action,
                element_index=index,
            ))
    return findings
