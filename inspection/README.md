# Controlled-demo inspection service

Python 3.9+ standard-library HTTP service exposing `POST /api/inspect` on `127.0.0.1:8787`.
It uses only local, deterministic fixtures: **no remote page visit, DNS lookup, credential access,
Monid call, payment, or live inspection occurs**. Synthetic results are marked with
`isControlledDemo: true` and explicit notes; they are not safety verdicts or live evidence.
Every controlled result states that anti-cloaking/geo-cloaking resistance is not demonstrated.
The service writes no evidence files and does not use `artifacts/validation`.

## Start

From the project root:

```bash
python3 -m inspection
```

Health check and captured-demo request:

```bash
curl --fail-with-body http://127.0.0.1:8787/health
curl --fail-with-body \
  -H 'Content-Type: application/json' \
  -H 'Origin: http://localhost:3000' \
  --data '{"url":"https://example.com/captured"}' \
  http://127.0.0.1:8787/api/inspect
```

Stop with Ctrl-C. The default listener is loopback-only; there is intentionally no CLI option to
expose it publicly.

## Test

```bash
python3 -W error::ResourceWarning -m unittest discover -s inspection/tests -t .
```

The tests include real HTTP requests to an ephemeral loopback listener, plus unit coverage for
URL rejection/redaction, DOM-only extraction, response contracts, and all three outcomes.

## Demo scenarios and response behavior

The scenario is stable for a redacted URL. URLs containing `unavailable`, `partial`, or
`captured`/`complete` select that fixture, in that precedence order. Other URLs are assigned a
stable scenario by SHA-256. Useful examples are:

- `https://example.com/captured` — parseable fixture DOM, a generated PNG data URL, three DOM
  findings, and explicitly synthetic sampled location (`IN`, never same-session confirmation).
- `https://example.com/partial` — retains actual fixture DOM findings and the generated PNG, with
  `missingComponents: ["location"]` and unconfirmed location.
- `https://example.com/unavailable` — no form findings or screenshot, and
  `unavailableReason: "controlled_demo_capture_unavailable"`.

Every successful HTTP response uses the requested schema (`schemaVersion: 1`). Findings come only
from fixture `input`, `select`, and `textarea` elements and associated labels. Form actions and
`requestedUrl` redact sensitive query values; URL fragments are discarded. `observedAt` records
when the synthetic observation was generated. The existing `open_official_resource` action keeps
its ID and links to `https://cybercrime.gov.in/`; its label also provides the verified official
Chakshu destination (`https://sancharsaathi.gov.in/sfc/`) for suspected-fraud communications within
30 days and advises people who lost money to call 1930 and contact their bank. This preserves the
shared action schema and unique action IDs. The action does not submit a report or promise recovery.

## Request bounds, CORS, and errors

- Exactly one JSON key, `{"url": string}`; UTF-8 `application/json`; duplicate keys rejected.
- Request body limited to 16 KiB, URL to 2048 characters, and client socket reads to 5 seconds.
- Only HTTP(S) URLs with public-looking literal IPs or valid multi-label public hostnames are
  accepted. Credentials, backslashes, local/private/non-routable IPs, localhost, local suffixes,
  and single-label hostnames are rejected. This service performs no fetch or DNS resolution, so
  validated hostnames are never used for network access.
- Local app origins on `localhost`, `127.0.0.1`, or `[::1]`, with any port, receive CORS headers.
  `OPTIONS /api/inspect` supports `POST, OPTIONS` and `Content-Type`. Requests without an Origin
  remain available to local CLI clients. Other origins receive HTTP 403.
- Errors are JSON objects of the form `{"error":{"code":"...","message":"..."}}` with explicit
  HTTP status codes: 400 (bad JSON/body), 403 (CORS), 404 (route), 405 (method; GET and other
  non-POST methods on `/api/inspect` return `Allow: POST`),
  411 (missing length), 413 (too large), 415 (media type), 422 (unsafe/invalid URL), and
  500 (unexpected failure).
  A provider-level unavailable capture remains a truthful HTTP 200 inspection with
  `status: "unavailable"`.

## Provider integration boundary

`InspectionProvider.inspect()` in `inspection/providers.py` accepts only an already validated and
redacted URL and returns a `ProviderObservation`. `ControlledDemoProvider` is its sole concrete
implementation. A future Monid adapter must be added only under separate explicit authorization;
it must enforce re-inspection/cost gates, bounded calls without implicit retries, SSRF-safe egress
(including redirect and DNS-rebinding checks), artifact caps, sensitive-data handling, and the same
partial/unavailable evidence rules. **The main integration concern is adapting real provider
output without mistaking a screenshot, requested proxy country, or live-looking payload for proof
of form controls, an Indian exit, or a complete capture.** No such live adapter is present here.
