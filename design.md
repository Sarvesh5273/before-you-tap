# Design Document

## Overview

This design covers one minimal Validation_Script that executes the finalized batch `BYT-SPIKE-00-B1` (nine named requests) through Monid's `/v1/run` wrapper for `mrscraper` `/scrape/screenshot`, then writes a truthful Validation_Report with a Decision_Outcome.

The script is a feasibility tool, not product code. It has one entry point, a few small modules, and local mock tests. It makes no network call until Sarvesh explicitly authorizes the exact batch. Even then, it makes only the calls named in the manifest.

### Locked execution context

| Item | Value |
|---|---|
| Wrapper | `POST https://api.monid.ai/v1/run` |
| Provider / endpoint | `mrscraper` / `/scrape/screenshot` |
| Payment source | Existing Monid workspace balance (Operator-checked: $1 USD) |
| Inspected quote | $0.001 per request, `PER_CALL` |
| Expected total | 9 × $0.001 = $0.009 |
| Hard cap | $0.02 |
| Allowed body fields | `url`, `screenshot`, `geoCode`, `proxyCountry`, `timeout` |
| Batch manifest | `artifacts/validation/BYT-SPIKE-00-B1.batch.json`, SHA-256 `0eea25f60a1e18c6652b879fd0d93c78e21364e5c1bc4223636f61f55fd7c68e` |
| Excluded | Circle, Coinbase wallet setup, Tilion, Litescrape, fallback providers, other lookup services, B1-GEO comparison, `browserRendering`, `maxAge`, `maxRetries`, `cookies`, `screenshot=true` |

### Key decisions

1. **Python 3.9 standard library only.** The machine has Python 3.9.6. The standard library covers HTTP (`urllib.request`), HTML parsing (`html.parser`), file locking (`fcntl`), hashing, JSON, and Keychain access (through the `security` command via `subprocess`). This satisfies "no dependencies unless necessary." Tests use `unittest`. Property tests use seeded generators from `random` rather than adding Hypothesis.
2. **The manifest is read-only input.** The script never edits `BYT-SPIKE-00-B1.batch.json`. Authorization lives in a separate file that binds to the manifest's SHA-256. If the manifest changes, the authorization no longer matches and nothing runs.
3. **Authorization requires an interactive terminal.** Only an `authorize` subcommand run on a TTY can write the authorization file. Sarvesh must type the batch name, the first 12 characters of the manifest hash, and the cap. Kiro must not run this subcommand.
4. **The ledger reserves before sending.** Each paid request is written to the Spend_Ledger, with its Current_Quote, before the HTTP call. If the process crashes mid-call, the request stays counted at its quote and cannot run again.
5. **The provider is one-shot.** Monid's wrapper returns one result per call, with no session proof. B1 can therefore produce Sampled_Exit evidence at best. `PASS` cannot be reached in B1. The best possible outcome is `PASS_LIMITED`.
6. **Response fields are checked, not assumed.** The provider summary says HTML accompanies the screenshot. The script still checks every real response for an actual `html` string and actual image bytes. It never substitutes a successful capture when either is missing.
7. **Raw evidence is quarantined.** Raw HTML, screenshots, and lookup payloads go to a git-ignored `quarantine/` subfolder. Repository-visible evidence holds only hashes, sizes, types, and sanitized metadata. A screenshot enters the shareable folder only after Sarvesh reviews it.

## Architecture

```mermaid
flowchart TD
    A[validate.py run] --> B{Manifest hash matches?}
    B -- no --> X[Refuse all: not_authorized]
    B -- yes --> C{Authorization file valid for this hash, batch, cap?}
    C -- no --> X
    C -- yes --> D{Ledger exists, readable, lock acquired?}
    D -- no --> L[Refuse all: ledger_unavailable]
    D -- yes --> E[For each of 9 requests, in manifest order]
    E --> F{Body exactly equals manifest body and passes schema allowlist?}
    F -- no --> N1[Refuse: not_authorized]
    F -- yes --> G{Identity already in ledger?}
    G -- yes --> N2[Refuse: duplicate_request, report stored result]
    G -- no --> H[POST /v1/inspect: Current_Quote]
    H --> I{Quote present, PER_CALL, USD, <= 0.001?}
    I -- no --> N3[Refuse: no_current_quote]
    I -- yes --> J{Spent + unknown-at-quote + quote <= 0.02?}
    J -- no --> N4[Refuse: cap_exceeded]
    J -- yes --> K[Ledger: RESERVED with quote, fsync]
    K --> M[POST /v1/run once, no retry]
    M --> P{200 sync or 202 async?}
    P -- 202 --> Q[Poll GET /v1/runs/runId: metadata reads, bounded]
    P -- 200 --> R[Record Run_Metadata, cost as reported]
    Q --> R
    R --> S[Ledger: SETTLED or FAILED]
    S --> E
    E -- done --> T[Classify captures, locations, case statuses]
    T --> U[Decide outcome]
    U --> V[Write sanitized report + evidence]
```

### Commands

| Command | Network | Purpose |
|---|---|---|
| `validate.py dry-run` | None | Prints the nine requests, identities, manifest hash, quote, expected total, and cap. |
| `validate.py init-ledger` | None | Creates an empty ledger bound to the batch ID and manifest hash. Refuses if one already exists. |
| `validate.py authorize` | None | TTY-only. Writes the authorization file after Sarvesh types the confirmations. |
| `validate.py run` | Monid only | Executes the batch under all checks. |
| `validate.py reconcile` | Monid only, metadata reads | Reads `GET /v1/runs/:runId` for ledger entries that have a runId but no settled cost. Never sends `/v1/run`. |
| `validate.py report` | None | Rebuilds the report from the ledger and the stored evidence. |

`run` and `reconcile` accept only the transport `MonidTransport`. Tests inject `MockTransport`. Under tests, a network guard replaces `socket.socket` with an object that raises, so no test can reach the network.

## Components and Interfaces

Files live under `spike/`:

```
spike/
  validate.py                 # CLI entry point (the Validation_Script)
  byt_spike/
    manifest.py               # load manifest, hash check, authorization file
    ledger.py                 # locked Spend_Ledger
    transport.py              # Transport protocol, MonidTransport
    mock_provider.py          # MockTransport, scripted responses, call log
    monid_adapter.py          # request validation, quote check, run, poll
    credentials.py            # Keychain retrieval
    sanitize.py               # Sanitizer, escaping
    capture.py                # screenshot/HTML checks, bot-check signatures
    forms.py                  # Form_Inspector
    location.py               # Normalized_Country, Sampled_Exit evaluation
    states.py                 # Case_Status mapping
    outcome.py                # Decision_Outcome
    evidence.py               # Evidence_Directory, quarantine, report writer
  tests/
    fixtures/                 # HTML, image, ipinfo, and Monid response fixtures
    test_*.py
```

### manifest.py

```python
MANIFEST_PATH = "artifacts/validation/BYT-SPIKE-00-B1.batch.json"
AUTH_PATH = "artifacts/validation/BYT-SPIKE-00-B1.authorization.json"

def load_manifest(path) -> Manifest            # parses JSON, computes sha256 of raw bytes
def load_authorization(path, manifest) -> Authorization  # raises NotAuthorized on any mismatch
def write_authorization_interactive(manifest) -> None    # requires sys.stdin.isatty() and sys.stdout.isatty()
```

The authorization file is valid only when all of the following hold:

- `batchName == "BYT-SPIKE-00-B1"`.
- `manifestSha256` equals the live hash of the manifest.
- `capUsd == 0.02` and `pricePerCallUsd == 0.001`.
- `requestIds` equals the manifest's nine IDs, in order.
- `authorizedBy == "Sarvesh"`, plus a UTC timestamp and the exact text Sarvesh typed.

The manifest's own `status` and `authorization: null` fields are never changed. While no valid authorization file exists, the effective status is `PENDING_OPERATOR_AUTHORIZATION`.

The authorization covers exactly these nine requests once each. After a request has a ledger entry, the authorization cannot run it again.

### ledger.py

```python
LEDGER_PATH = "artifacts/validation/spend-ledger.jsonl"
LOCK_PATH   = "artifacts/validation/spend-ledger.lock"

class Ledger:
    @classmethod
    def open_locked(cls, path, lock_path, batch_id, manifest_sha) -> "Ledger"  # raises LedgerUnavailable
    def has(self, identity: str) -> bool
    def committed_spend(self) -> Decimal      # see cap formula
    def reserve(self, identity, request_id, quote: Quote) -> None   # append + flush + fsync
    def mark_sent(self, identity, monid_run_id: Optional[str]) -> None
    def settle(self, identity, cost: CostFact, http_status, failure: Optional[str]) -> None
```

- **Lock.** The ledger takes `fcntl.flock(LOCK_EX | LOCK_NB)` on the lock file. If the lock is already held, `LedgerUnavailable` is raised and the run assigns `ledger_unavailable` to every case. There is no waiting.
- **Missing ledger.** A missing ledger file also raises `LedgerUnavailable`. Only `init-ledger` creates the ledger.
- **Format.** The file is append-only JSON lines. The first line is a header (`batch_id`, `manifest_sha256`, `cap_usd`). Each later line is an event: `RESERVED`, `SENT`, `SETTLED`, or `FAILED`. Header mismatch, corrupt JSON, or an unknown event type all raise `LedgerUnavailable`.
- **Decimal arithmetic.** All money uses `decimal.Decimal` built from strings. Floats are never used.
- **Request identity.**
  ```
  identity = sha256(canonical_json({
      "batch": "BYT-SPIKE-00-B1",
      "requestId": "B1/C1-telstra/lookup-pre",   # carries case and role
      "role": "lookup-pre",
      "provider": "mrscraper",
      "endpoint": "/scrape/screenshot",
      "url": normalized_url,
      "config": {"screenshot":..., "geoCode":..., "proxyCountry":..., "timeout":...}
  }))
  ```
  `canonical_json` sorts keys and uses no extra whitespace. A pre lookup and a post lookup have identical bodies but different `requestId` and `role`, so their identities differ and neither counts as a repeat of the other. The requirements' "case name" corresponds to the manifest `id`.
- **Cap formula.** Per entry, the ledger counts the reported cost if Monid reported one. Otherwise it counts the reserved quote. This applies to RESERVED-only entries, SENT entries with unknown cost, and FAILED entries without a reported cost.
  ```
  committed = Σ cost_reported (where reported) + Σ quote (where cost not reported)
  allowed   = committed + new_quote <= 0.02
  ```
- **Three separate fields.** Quote, reported charge, and failure are stored separately. `CostFact` is one of:
  - `Reported(value)`: Monid returned a numeric `cost.value`, including `0`.
  - `Unreported`: `cost` was null or absent.
  - `NotSent`: the request was refused before any HTTP call.

  A null cost is never written as `0`. A non-2xx failure is recorded as "not billed" only if Monid's run record shows `cost.value == 0`. If the run record shows null, the charge is recorded as `Unreported`, together with the Operator-reported billing rule as a note.
- **Metadata reads.** `reconcile` and the async polling inside `run` call only `settle` on an existing entry. They never call `reserve`.

### transport.py and mock_provider.py

```python
class Transport(Protocol):
    def post_json(self, path: str, body: dict, timeout_s: float) -> HttpResult
    def get_json(self, path: str, timeout_s: float) -> HttpResult

class MonidTransport(Transport):     # base URL fixed to https://api.monid.ai; paths allowlisted
    ALLOWED = {("POST", "/v1/inspect"), ("POST", "/v1/run"), ("GET", "/v1/runs/")}

class MockTransport(Transport):      # scripted responses; records every call
    calls: list[RecordedCall]
```

`MonidTransport` refuses any path outside `ALLOWED`. `GET /v1/runs/` is a prefix that must be followed by an ID matching `^[0-9A-HJKMNP-TV-Z]{26}$` (a ULID). `MockTransport` returns scripted results and keeps a call log. Tests assert exact call counts and payloads against that log.

### credentials.py

```python
KEYCHAIN_SERVICE = "burn-the-chat-monid-validation"
def load_monid_key() -> Secret   # subprocess: security find-generic-password -s <service> -w
```

- The key is read inside the client process at run time. It is never expected in the environment, and the Monid CLI is not installed.
- `Secret` wraps the value. Its `__repr__` and `__str__` return `"<redacted>"`, and it exposes the raw value only to `MonidTransport` when building the `Authorization` header.
- The subprocess argument list contains only the service name. stderr is discarded, and failures raise `CredentialUnavailable`, whose message never includes command output. A missing credential means the run refuses all requests before any network call.
- The key value is registered with the Sanitizer as a literal to scrub everywhere.

### monid_adapter.py

```python
ALLOWED_BODY_KEYS = {"url", "screenshot", "geoCode", "proxyCountry", "timeout"}

def validate_request(manifest_req, outgoing: dict) -> None          # raises NotAuthorized
def current_quote(transport) -> Optional[Quote]                     # POST /v1/inspect
def execute(transport, ledger, manifest_req, quote) -> RunRecord    # one /v1/run, no retry
```

`validate_request` requires all of the following. Any failure raises `NotAuthorized` before the transport is touched.

- The top-level keys are exactly `provider`, `endpoint`, and `input`. `input` has exactly the key `body`.
- `provider == "mrscraper"` and `endpoint == "/scrape/screenshot"`.
- `set(body) == ALLOWED_BODY_KEYS`. There are no extra keys, so `browserRendering`, `maxAge`, `maxRetries`, `cookies`, and boolean `screenshot` are rejected.
- `screenshot` is in `{"full", "top"}`. `geoCode == proxyCountry == "in"`. `timeout == 60` as an integer.
- Lookup roles require `url == "https://ipinfo.io/json"` and `screenshot == "top"`. Render roles require `screenshot == "full"`.
- `outgoing` is byte-for-byte equal, after canonical JSON, to the manifest entry for this request ID. Request IDs absent from the manifest are rejected.

`current_quote` sends `POST /v1/inspect {"provider":"mrscraper","endpoint":"/scrape/screenshot"}` immediately before each paid request. A quote is accepted only if `price.type == "PER_CALL"`, `price.currency == "USD"`, and `price.amount` is numeric and `<= 0.001`. Missing, malformed, per-result, or higher prices return `None`, and the request is refused with `no_current_quote`. The inspect call is not a paid request and is not written to the ledger. Its response timestamp is stored as the quote's read time.

`execute`:

1. Calls `ledger.reserve`.
2. Sends one `POST /v1/run`, with an HTTP client timeout of 90 s (the provider's 60 s plus margin).
3. On `200`, records the response. On `202`, polls `GET /v1/runs/:runId` every 5 s until `COMPLETED` or `FAILED`, for at most 120 s. These polls are metadata reads.
4. On a client timeout or connection error, the request is not retried. The ledger entry stays counted at its quote, with `Unreported` cost, and the attempt is recorded as `timeout` or `provider_error`.
5. Calls `ledger.settle` with the facts Monid returned: `runId`, `status`, `providerResponse.httpStatus`, `price`, `cost`, `createdAt`, `startedAt`, and `completedAt`.

### capture.py

```python
def check_render(run: RunRecord) -> RenderEvidence
```

The function reads only `output.html` (must be a string) and `output.screenshot` (a base64 string, optionally with a `data:image/...;base64,` prefix). Every other top-level output key is listed in `response_types` and otherwise ignored.

- **Screenshot.** The screenshot is accepted only if it decodes and starts with PNG (`\x89PNG\r\n\x1a\n`) or JPEG (`\xff\xd8\xff`) magic bytes. For PNG, the IHDR width and height must both be greater than 1. Anything else gives `screenshot_ok = False`, with a reason.
- **HTML.**
  - An empty or whitespace-only HTML string is `empty`.
  - A missing or non-string `html` field is `unparseable`, with the detail "html absent".
  - The HTML is Parseable_HTML only if `html.parser` processes it without error and at least one start tag appears inside `body`. When no explicit `body` tag exists, the parser's implied body counts.
- **Bot check.** Bot-check signatures come from a documented, fixed list in `capture.py`. A page is a bot check only if it matches an interstitial signature, or a CAPTCHA widget is its only interactive control. An HTTP 200 never overrides a bot-check match.

  | Signature | Match |
  |---|---|
  | Cloudflare challenge | `<title>Just a moment...</title>`, `/cdn-cgi/challenge-platform/`, `cf-chl-` |
  | Cloudflare block | `<title>Attention Required! \| Cloudflare</title>` |
  | DataDome | `captcha-delivery.com` |
  | PerimeterX / HUMAN | `px-captcha` |
  | Generic CAPTCHA-only | A `g-recaptcha`, `h-captcha`, or `cf-turnstile` widget, with no non-hidden `input`, `select`, or `textarea` outside the widget |

- **Cache.** The wrapper is not sent `maxAge`. A response is marked `cached` only when Monid or MrScraper returns an explicit cache indicator in the run record or output. Otherwise `freshness` is recorded as `"not reported"`, and nothing is assumed.
- **Final URL.** The final URL is recorded from the response if present, otherwise as `"not reported"`. It is never invented.

### forms.py (Form_Inspector)

```python
def extract_fields(html: str) -> list[SensitiveField]   # deterministic, document order
```

- **Parser.** A `html.parser.HTMLParser` subclass builds a light element list. Each element records its tag, its attributes (lower-cased names), its enclosing `form` element's `action`, and its label text. Label text comes from `<label for=id>`, or from a wrapping `<label>`, after whitespace collapse and lower-casing.
- **Candidates.** Only `input`, `select`, and `textarea` elements are candidates. Page text outside an associated label is never examined.
- **Password rule.** An element is a password field if `type == "password"`, or `autocomplete` is `current-password` or `new-password`.
- **OTP rule.** An element is an OTP field if `autocomplete == "one-time-code"`, or its `name`, `id`, `placeholder`, or associated label contains a term from `OTP_TERMS`: `otp`, `one-time`, `one time`, `verification code`, `security code`, `passcode`, `2fa`, `mfa`, `sms code`, `auth code`.
- **Payment rule.** An element is a payment field if `autocomplete` starts with `cc-`, or its `name`, `id`, `placeholder`, or associated label contains a term from `PAYMENT_TERMS`:
  - card number: `card number`, `cardnumber`, `card_no`, `ccnum`, `pan`
  - expiry: `expiry`, `expiration`, `exp date`, `mm/yy`
  - CVV: `cvv`, `cvc`, `csc`
  - UPI PIN: `upi pin`, `upipin`, `upi_pin`
  - bank account: `account number`, `acct`, `account_no`, `ifsc`

  Matching uses whole-token boundaries, so `pan` does not match `company`.
- **Output.** Each finding records `category`, `rule`, `attributes`, `form_action` (or `None`), and `element_index`. One element can match more than one category. Each match becomes a separate finding.
- **Scope of findings.** Findings report form structure only. A password or OTP field also appears on legitimate sites, so the report never treats a field as evidence of fraud.
- **No interaction.** The script only parses returned HTML strings. It never drives a browser, and it never fills, focuses, clicks, or submits anything.

### location.py

```python
SAMPLED_LABEL = "sampled exit—not same-session confirmation"

def parse_lookup(run: RunRecord) -> LocationEvidence
def evaluate_pair(pre: LocationEvidence, post: LocationEvidence,
                  pre_cfg, render_cfg, post_cfg, order_ok: bool) -> SampledExit
```

`parse_lookup` takes the ipinfo JSON from `output.html`. It first tries the whole HTML string as JSON. If that fails, it tries the text content of `<pre>`, or of `<body>` when no `<pre>` exists, after HTML-unescaping. The lookup screenshot is preserved as evidence but never used to read a country.

- **Country field.** The documented field is ipinfo's `country`, an ISO 3166 alpha-2 string. `normalized = country.strip().upper()` and must match `^[A-Z]{2}$`. The requested `geoCode` and `proxyCountry`, and fields such as `region`, `city`, `org`, and `timezone`, are never used to derive the country.
- **Adequacy.** A lookup is adequate only if the run was 2xx, the payload parsed as a JSON object, `country` is present and non-empty, `normalized == "IN"`, the payload has no `bogon` or `error` key, and no cache indicator is set. Any other result is Inadequate_Location_Evidence.
- **Observed metadata.** The `ip`, `city`, `region`, `org` (ASN), and `timezone` fields are kept as metadata. The IP is masked in the report (for example `103.21.x.x`). Differences in these fields between pre and post do not affect agreement.
- **Pair agreement.** `evaluate_pair` returns `adequate = True` only when all of the following hold. The result always carries `SAMPLED_LABEL` and `level = "sampled"`.
  - Both lookups are adequate with `IN`.
  - `pre_cfg`, `render_cfg`, and `post_cfg` have equal `geoCode`, `proxyCountry`, and `timeout`.
  - `order_ok` holds: the pre lookup completed before the render was sent, the post lookup was sent after the render completed, and all three requests are in this batch run.
- **No same-session evidence.** `Same_Session_Evidence` is never produced, because the wrapper supplies no session proof. There is no code path that creates a session ID.

### states.py

```python
def map_case(gate: Optional[str], render: RenderEvidence, fields: Optional[list],
             location: SampledExit) -> CaseResult
```

Rules are applied in this order. Exactly one Case_Status results.

1. A gate refusal on the render request (`ledger_unavailable`, `not_authorized`, `no_current_quote`, `cap_exceeded`, `duplicate_request`) gives `unavailable` with that reason. For `duplicate_request`, the earlier stored case result is reported alongside.
2. A client timeout gives `timeout`. An HTTP 4xx or 5xx, a network block, or a provider block response gives `blocked`. A provider error that fits no other reason gives `provider_error`.
3. An explicit cache indicator gives `cached`.
4. A bot-check signature match gives `bot_check`.
5. An empty body gives `empty`. HTML that is absent or not Parseable_HTML gives `unparseable`. This applies even when a screenshot exists. The screenshot hash is recorded, but no capture is credited.
6. Parseable_HTML with any failed component gives `partial_evidence`. The fields actually observed are kept, and the Missing_Component_List names each failure: `screenshot`, `location_pre`, `location_post`, `location_agreement`, or `form_extraction`.
7. Otherwise, a Capture_Success with completed form extraction and an adequate Sampled_Exit gives `evidence_captured`.

When the status is `unavailable`, `fields` is set to `None` and `form_extraction = "not performed"`. A zero count is never reported. No status, label, or message uses the words "safe", "clean", or "verified" about a target page. A test scans every report string for those words.

`capture_success(case) = screenshot_ok and parseable_html and not bot_check`. A case can be `partial_evidence` because only its location failed and still be a Capture_Success.

### outcome.py

```python
def decide(cases: list[CaseResult]) -> Decision
```

- `captures` is the set of cases where `capture_success` is true.
- `counted_sampled` is the subset of `captures` whose Sampled_Exit is adequate.
- `counted_same_session` is the subset with adequate Same_Session_Evidence. It is always empty in B1.

| Order | Condition | Outcome |
|---|---|---|
| 1 | `len(captures) < 2` | `FAIL` |
| 2 | `len(counted_same_session) >= 2` | `PASS` |
| 3 | `len(counted_sampled) >= 2` | `PASS_LIMITED` |
| 4 | otherwise | `RENDERED_INSPECTION_PROVEN; INDIA_EXIT_UNCONFIRMED` |

A case with inadequate, contradictory, or unverifiable location evidence is never counted toward rows 2 or 3.

Each outcome adds fixed report statements:

- **`PASS` and `PASS_LIMITED`:** "Permits progression to a product specification only. Does not approve production launch, deployment, marketing claims, paid usage, new spending, fallback providers, wallet reservation, or new feature scope."
- **`PASS_LIMITED` also adds:** "Demo, README, and investigative-screen claims must stay limited to sampled evidence. This is not same-session proof and does not establish anti-cloaking."
- **`INDIA_EXIT_UNCONFIRMED` and `FAIL`:** "Before You Tap stops at this spike. The Indian-exit differentiator is not validated. The Forkline fallback is considered only after the Operator reviews this evidence." No replacement product is proposed.

### evidence.py and sanitize.py

The Evidence_Directory is `artifacts/validation/<UTC timestamp, e.g. 20261219T163000Z>/`:

```
report.md                 # sanitized human report
report.json               # same content, machine-readable
runs/<requestId-slug>.json   # sanitized Run_Metadata
captures/<requestId-slug>.json  # types, sizes, sha256, status, final URL, freshness
locations/<requestId-slug>.json # sanitized lookup (country, masked ip, city, org, timestamps, label)
fields/<case>.json        # Sensitive_Field findings or "not performed"
quarantine/               # git-ignored: raw html, screenshot files, raw ipinfo payloads
```

- `artifacts/validation/*/quarantine/` and the authorization file are added to `.gitignore`. A shareable screenshot is copied out of quarantine only after Sarvesh reviews it. Until then the report shows its hash and the reason "withheld pending operator review".
- **Sanitizer.** It runs on every object before it is written to a file or a log. It scrubs:
  - the Keychain secret literal
  - anything matching `monid_live_[A-Za-z0-9_\-]+` or `Bearer\s+\S+`
  - `Authorization`, `Cookie`, and `Set-Cookie` header values
  - keys named `token`, `apiKey`, `api_key`, `secret`, `password`, `cookie`, `session`
  - query-string values in any URL, which become `key=<redacted>`
- **Escaping.** Page-derived text in `report.md` is passed through `html.escape` and placed inside fenced code spans.
- **Report contents (Req 9).** The report includes:
  - every request (ID, role, provider, endpoint, sanitized body), with quote, reported cost or "unknown", failure, duration, HTTP status, and response types
  - every case's status, with its reason or missing components
  - location evidence, with its level and label
  - capture references and Sensitive_Fields
  - the Decision_Outcome and its fixed statements
  - the Claim_Register
  - limitations
- **Fixed control statements (Req 8).**
  - epfindia.gov.in is the Geo_Control_Page candidate. It returned HTTP 403 from a US exit on December 19, 2026, as observed by the Operator.
  - The OpenPhish samples are not India-targeted and validate capture mechanics only.
  - The three case URLs are feed-reported candidates, not independently verified malicious sites.
  - Geo-cloaking resistance: "not demonstrated" (B1 contains no GEO comparison).
  - Page disappearance or HTTP failure does not show whether a site was safe or malicious.

### Linked screenshot artifacts (sfs.monid.ai)

Monid's documented `/scrape/screenshot` output may carry the screenshot as the base64 `screenshot` string, or as a file link in `image` (optionally also `image_jpeg`) on `sfs.monid.ai`. `spike/byt_spike/artifact_fetch.py` handles the link form.

- **Precedence.** A `screenshot` that decodes to an accepted PNG/JPEG wins. Otherwise `image` is fetched, then `image_jpeg` if `image` failed. `RenderEvidence.screenshot_source` is `base64`, `image`, `image_jpeg` or `absent`. An invalid base64 string with a link present keeps both reasons. `capture.py` stays pure (`resolve_screenshot`); `validate.py` performs the fetch after the batch and attaches the bytes and fetch facts to the RunRecord (`fetched_screenshot`, `screenshot_fetch`, never serialized). Only URLs that literally appear in that record's output are fetched. Fetched bytes pass the same `image_type` checks.
- **Host allowlist.** HTTPS only, hostname exactly `sfs.monid.ai` (case-insensitive), no subdomain, no userinfo, no port other than 443. Anything else is refused before any socket (`artifact URL not https`, `artifact host not allowlisted`).
- **No credentials.** The request carries only a fixed `Accept: image/png, image/jpeg` and a fixed `User-Agent`. No Authorization, no cookies. Environment proxies are ignored (empty `ProxyHandler`).
- **No redirects.** Any 3xx is the failure `redirect not followed`. TLS uses `ssl.create_default_context()`; certificate verification is never disabled.
- **Bounds.** 20 s timeout; 15 MiB limit checked on `Content-Length` and while reading. HTML, text, empty, oversized or non-image bytes are not a captured image; received bytes are hashed for the record, but `screenshot_ok` is false. Failure reasons name the condition or exception type only.
- **Sanitized links only.** Only the Sanitizer output of the link (signed query values become `<redacted>`, userinfo removed) is printed or stored. Raw fetched bytes go only to `quarantine/`, shareable false, withheld pending operator review. `captures/`, `locations/`, `report.md` and `report.json` carry the source, the sanitized link and the fetch outcome. `response_types` lists `image:link` / `image_jpeg:link` and the fetched media type.
- **Spend isolation.** Artifact fetches go only through the injected `artifact_fetcher` (live: `HttpsArtifactFetcher`; tests: `MockArtifactFetcher`; none configured: no fetch, reason `artifact fetcher not configured`; a mock run refuses the real fetcher). They never use the Monid transport, never call `/v1/run` or `/v1/inspect`, never touch the ledger, and are not renders or metadata reads. runId, cost, quote and the ledger entry are unchanged. `report` rebuilds from stored evidence and never re-fetches. A rerun of `run` refuses as `duplicate_request` before any fetch.
- **Reconcile failure preservation.** `reconcile` passes the entry's existing failure through to `settle`. When there is none and the Monid record's status is not `COMPLETED`, or `providerResponse.httpStatus` is non-2xx, it records `monid_status_<status>` or `provider_http_<code>`. A metadata read never clears a failure, never changes a case status, never adds output, never fetches artifacts and is never proof of capture.

## Data Models

```python
@dataclass(frozen=True)
class Quote:
    amount_usd: Decimal; price_type: str; currency: str
    source: str            # "POST /v1/inspect"
    read_at: str           # ISO 8601 UTC

class CostFact:            # tagged union
    Reported(value: Decimal) | Unreported(note: str) | NotSent()

@dataclass
class RunMetadata:
    batch_id: str; request_id: str; role: str            # lookup-pre | render | lookup-post
    identity: str; provider: str; endpoint: str
    body: dict                                            # sanitized, equals manifest body
    monid_run_id: Optional[str]; monid_status: Optional[str]   # COMPLETED | FAILED | None
    request_sent_at: Optional[str]; response_received_at: Optional[str]
    monid_created_at: Optional[str]; monid_started_at: Optional[str]; monid_completed_at: Optional[str]
    duration_ms: Optional[int]
    provider_http_status: Optional[int]
    response_types: list[str]                             # observed output keys + content types
    quote: Optional[Quote]; cost: CostFact
    failure: Optional[str]                                 # refusal or error reason, separate from cost
    freshness: str                                         # explicit indicator value or "not reported"
    metadata_reads: int                                    # polls/reconcile reads, never billed as runs

@dataclass
class ArtifactRef:
    kind: str              # "html" | "screenshot" | "location_payload"
    media_type: str        # "text/html" | "image/png" | "image/jpeg" | "application/json"
    byte_size: int; sha256: str
    stored_at: str         # quarantine path (relative); never a public URL
    shareable: bool        # False until Operator review

@dataclass
class RenderEvidence:
    request_id: str
    html: Optional[ArtifactRef]; screenshot: Optional[ArtifactRef]
    parseable_html: bool; screenshot_ok: bool; screenshot_reason: Optional[str]
    bot_check: Optional[str]        # matched signature name
    cached: bool; final_url: str    # value or "not reported"
    captured_at: Optional[str]

@dataclass
class LocationEvidence:
    request_id: str; role: str                     # lookup-pre | lookup-post
    payload: Optional[ArtifactRef]                 # raw payload in quarantine
    country_field: Optional[str]                   # raw value of ipinfo "country"
    normalized_country: Optional[str]              # "IN", other alpha-2, or None
    observed: dict                                 # masked ip, city, region, org, timezone
    adequate: bool; inadequate_reason: Optional[str]
    observed_at: Optional[str]

@dataclass
class SampledExit:
    level: str = "sampled"
    label: str = SAMPLED_LABEL
    pre: LocationEvidence; post: LocationEvidence
    config_identical: bool; order_ok: bool; adequate: bool

@dataclass
class SensitiveField:
    category: str          # "password" | "otp" | "payment"
    rule: str              # e.g. "type=password", "autocomplete=one-time-code", "label~cvv"
    attributes: dict; form_action: Optional[str]; element_index: int

@dataclass
class CaseResult:
    case: str              # "C1-telstra" | "C2-ledger" | "C3-facebook"
    status: str            # "evidence_captured" | "partial_evidence" | "unavailable"
    unavailable_reason: Optional[str]
    missing_components: list[str]     # non-empty only for partial_evidence
    fields: Optional[list[SensitiveField]]   # None when unavailable
    form_extraction: str   # "performed" | "not performed"
    capture_success: bool
    location: SampledExit

@dataclass
class Decision:
    outcome: str; counted_cases: list[str]; statements: list[str]; claims: list[dict]
```

Ledger event line:

```json
{"event":"RESERVED","identity":"<sha256>","requestId":"B1/C1-telstra/lookup-pre","quoteUsd":"0.001","quoteReadAt":"2026-...Z","at":"2026-...Z"}
{"event":"SENT","identity":"<sha256>","monidRunId":"01J...","at":"..."}
{"event":"SETTLED","identity":"<sha256>","cost":{"kind":"reported","valueUsd":"0.001"},"httpStatus":200,"failure":null,"at":"..."}
```

## Error Handling

| Condition | Effect | Ledger | Network calls |
|---|---|---|---|
| Manifest hash mismatch or authorization missing/invalid | All nine `not_authorized` | Untouched | None |
| Ledger missing, corrupt, header mismatch, or lock held | All nine `ledger_unavailable` | Untouched | None |
| Keychain credential unavailable | Run aborts before network; no case marked captured | Untouched | None |
| Body differs from manifest or fails allowlist | That request `not_authorized` | No entry | None for that request |
| Identity already in ledger | `duplicate_request`; stored result reported | No new entry | None for that request |
| Inspect fails, price missing, non-PER_CALL, or > $0.001 | `no_current_quote` | No entry | One inspect call only |
| Committed + quote > $0.02 | `cap_exceeded` | No entry | One inspect call only |
| `/v1/run` client timeout or connection error | `timeout` / `provider_error`; no retry | RESERVED stays; cost `Unreported`, counted at quote | One run call |
| Monid `FAILED` or provider non-2xx | `blocked` or `provider_error` | SETTLED with cost as Monid reports it | One run call (+ metadata reads) |
| Unrecognized output shape | `provider_error`; observed keys recorded | SETTLED | One run call |
| Process crash mid-run | Next run sees entries; reserved identities refused | Entries remain; counted at quote | `reconcile` may read metadata only |

A failure in one request never triggers another paid request. Remaining requests still go through their own checks. The pre/post order requirement means a missing pre lookup makes that case's Sampled_Exit inadequate. It does not cause any lookup to be re-run.

## Testing Strategy

- **No paid calls in tests.** All automated tests run with `MockTransport` and the socket guard. Tests import no `MonidTransport` instance and never read the Keychain. Credential tests replace `subprocess.run` with a fake.
- **What mocks prove.** Mocks prove only local behavior: refusals, ledger accounting, mapping, parsing, redaction, and report wording. They never prove live rendering, a real Indian exit, or a successful phishing inspection. Any report produced from a mock run is stamped `MOCK RUN — NOT EVIDENCE OF LIVE BEHAVIOR` in its title, and its outcome is prefixed with `MOCK:`.
- **Example and fixture tests (`unittest`).** These cover:
  - each Unavailable_Reason
  - both `partial_evidence` paths (HTML without a screenshot, and HTML with a failed location)
  - a screenshot with absent HTML, which is unavailable
  - an HTTP 200 bot-check page
  - the password, OTP, payment, and benign field fixtures, plus OTP text with no element
  - every ledger refusal scenario from Req 3.14
  - an unsupported-parameter rejection for each forbidden key
  - the seeded-secret redaction scan (Req 9.13)
  - the fixed report statements
- **Property tests.** The randomized correctness properties below use `random.Random(seed)` with fixed seeds and at least 100 generated cases each. A failing case prints its seed and input. There is no third-party library.
- **Smoke checks.** These cover:
  - `dry-run` makes zero network calls and prints exactly the nine manifest IDs.
  - The manifest's SHA-256 is unchanged after any command.
  - `requirements.md` is unchanged.
- **Live verification.** Live verification happens only after Sarvesh's authorization, in D6. Criteria that need a live response (1.2, 1.11, 4.1, and all live capture and location results) stay "unverified, awaiting authorized live run" until then.

### Requirements traceability

| Requirement | Design decision | Local check | Evidence artifact |
|---|---|---|---|
| 1.1, 1.4, 1.6 | One-shot wrapper; no Same_Session_Evidence path | `test_location.test_no_same_session` | test log |
| 1.2, 1.3 | `evaluate_pair`, `SAMPLED_LABEL` | `test_location.test_pair_label` | test log; live `locations/*.json` |
| 1.5, 1.7, 1.9 | `parse_lookup` reads only `country` | Property 4 | test log |
| 1.8 | `evaluate_pair` agreement rule | Property 5 | test log |
| 1.10 | Adequacy rules | Property 4, fixtures | test log |
| 1.11 | `locations/` + quarantine raw payload | `test_evidence.test_location_preserved` | live Evidence_Directory |
| 2.1–2.4, 2.6 | Already met by manifest and Operator inspect; no session provider | Manifest review | `BYT-SPIKE-00-B1.batch.json` |
| 2.5, 2.7 | Transport allowlist; `no_current_quote` | `test_adapter.test_allowlist`, quote tests | test log |
| 3.1, 3.2, 3.11 | `validate_request`, authorization binding | Property 3, `test_auth` | test log |
| 3.3, 3.4 | `current_quote` before each run | `test_spend.test_missing_quote`, `test_increased_quote` | mock call log |
| 3.5, 3.6 | `flock` non-blocking; init-only ledger | `test_spend.test_lock_held`, `test_unreadable` | mock call log |
| 3.7 | Identity includes role | Property 1, `test_spend.test_duplicate` | mock call log |
| 3.8 | Reserve + fsync before send | `test_spend.test_reserve_before_send` | ledger file |
| 3.9 | Cap formula with unknown-at-quote | Property 2, `test_spend.test_over_cap` | mock call log |
| 3.10 | No retry anywhere | `test_spend.test_no_retry` | mock call log |
| 3.12 | Polls/reconcile only `settle` | `test_spend.test_metadata_read_not_paid` | ledger file |
| 3.13 | Socket guard; MockTransport | All tests | test log |
| 3.14 | Combined scenarios | D5 suite | mock call log |
| 4.1, 4.4 | `RenderEvidence`, `ArtifactRef`, quarantine | `test_capture` | live `captures/*.json` |
| 4.2 | `map_case` rule 7 | Property 7 | test log |
| 4.3 | Fields only from HTML | `test_states.test_screenshot_only` | test log |
| 5.1–5.7, 5.10 | `forms.py` rules and term lists | `test_forms` fixtures | test log |
| 5.3, 5.8 | Element-only, deterministic | Property 6 | test log |
| 5.9 | No browser driving | Code review + smoke | review note |
| 6.1, 6.2, 6.10, 6.11 | `map_case` ordering | Property 7 | test log |
| 6.3–6.9, 6.13 | Reason fixtures | `test_states` | test log |
| 6.12 | Fixed statement | `test_report.test_statements` | report |
| 7.1–7.5 | `decide` table | Property 8 | test log |
| 7.6–7.11 | Fixed statements | `test_report.test_statements` | report |
| 8.1–8.6 | Fixed control statements; "not demonstrated" | `test_report.test_claims` | report |
| 9.1–9.10 | `evidence.py` | `test_report`, mock end-to-end | mock report (stamped MOCK) |
| 9.3 | `CostFact.Unreported` | Property 2, `test_report.test_unknown_cost` | report |
| 9.11, 9.13 | Sanitizer | Property 9, `test_redaction` | test log, grep of output tree |
| 9.12 | Quarantine + Operator review | `test_evidence.test_withheld` | report |
| 10.1–10.4 | Parse-only; no browser; allowlisted transport | Code review + allowlist tests | review note |
| 10.5 | `html.escape` | Property 10 | test log |
| 11.1–11.5 | Implementation/verification fields in tasks.md | Review | tasks.md |

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system, essentially a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: No identity executes twice

*For any* generated sequence of the nine manifest requests, with arbitrary repeats and orderings, run against a fresh ledger and the mock transport, the mock records at most one `/v1/run` call per Request_Identity. A pre lookup and a post lookup of the same case are each allowed one call.

**Validates: Requirements 3.7, 3.8**

### Property 2: Cap accounting never undercounts

*For any* generated sequence of quotes (0 to 0.005) and settlement outcomes (reported cost, reported zero, unreported, not sent), the committed spend equals the reported costs plus the quotes of entries whose cost was not reported. No request is executed when committed spend plus its quote exceeds 0.02. An unreported cost is never stored or reported as 0.

**Validates: Requirements 3.9, 9.3**

### Property 3: Only the exact manifest body reaches the transport

*For any* mutation of a manifest request (an added key from a pool that includes `browserRendering`, `maxAge`, `maxRetries`, `cookies`, and random keys; a removed key; a changed value; a boolean `screenshot`; a changed provider, endpoint, or URL), `validate_request` raises `NotAuthorized` and the mock transport records no call.

**Validates: Requirements 3.1, 3.2, 3.11**

### Property 4: Country comes only from the documented field

*For any* generated ipinfo-like payload, `normalized_country` equals `country.strip().upper()` when that value matches `^[A-Z]{2}$`, and is `None` otherwise. A lookup is adequate only when that value is `IN` and no error, bogon, or cache marker is present. Changing `geoCode`, `proxyCountry`, `region`, `city`, `org`, or `timezone` never changes the result.

**Validates: Requirements 1.5, 1.7, 1.10**

### Property 5: Sampled agreement depends only on country IN

*For any* pair of adequate-format lookups with identical configuration and valid ordering, `evaluate_pair` is adequate exactly when both normalized countries are `IN`. Varying IP, city, region, or ASN within either payload never changes the result, and every result carries the sampled label.

**Validates: Requirements 1.3, 1.8, 1.9**

### Property 6: Field extraction is element-based and deterministic

*For any* generated HTML document built from random benign and sensitive elements, extracting fields twice yields identical findings. Inserting random text nodes containing OTP, password, or payment keywords outside any label never changes the findings.

**Validates: Requirements 5.2, 5.3, 5.8**

### Property 7: Every case gets exactly one honest status

*For any* combination of gate result, render facts (HTTP status, timeout, cache flag, bot-check, HTML presence and parseability, screenshot validity), and location adequacy, `map_case` returns exactly one Case_Status. `unavailable` always has a reason, `fields is None`, and `form_extraction == "not performed"`. `partial_evidence` always has parseable HTML and a non-empty Missing_Component_List. `evidence_captured` occurs only with a valid screenshot, parseable HTML, no bot check, and an adequate Sampled_Exit. No produced string contains "safe", "clean", or "verified" about the page.

**Validates: Requirements 4.2, 6.1, 6.2, 6.10, 6.11**

### Property 8: Outcome matches the reference decision table

*For any* generated list of three CaseResults, `decide` returns the outcome given by an independent reference implementation of the outcome table. In particular, `FAIL` occurs exactly when fewer than two captures succeed. `PASS` never occurs without two cases having Same_Session_Evidence. Cases with inadequate location are never counted.

**Validates: Requirements 7.1, 7.2, 7.3, 7.4, 7.5**

### Property 9: Sanitized output never contains a secret

*For any* random secret string, seeded into random positions of nested dicts, lists, header maps, URL query strings, and free text, the sanitized output's JSON serialization does not contain the secret, any `monid_live_` token, or any `Bearer` credential.

**Validates: Requirements 9.11**

### Property 10: Page-derived text is escaped

*For any* generated string containing markup characters, the report's rendering of page-derived text contains no unescaped `<`, `>`, or `&` from the original string.

**Validates: Requirements 10.5**
