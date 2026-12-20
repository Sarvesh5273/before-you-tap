# Before You Tap

What would a suspicious login page ask you to enter? Before You Tap lets you check the screenshot and form fields without visiting the page.

[Watch the 52-second captioned demo](https://raw.githubusercontent.com/Sarvesh5273/before-you-tap/main/artifacts/submission/before-you-tap-captioned.mp4) · [Inspect the evidence](evidence/authorized/bundle.json)

**Try the first two examples below.** In the first, compare the password and one-time code fields with the screenshot. In the second, the missing location check moves ahead of the screenshot. OpenUI composes the view live. The captured facts stay fixed.

This build replays three authorized Monid captures. It cannot inspect a new site on demand or determine whether a page is safe. Paste the examples only into the app's inspection field.

## Run locally

Prerequisites: Python 3.9+, Node.js 20.19+ or 22.12+, npm.

```bash
npm --prefix app ci
cp app/.env.example app/.env
```

Set your server-side `THESYS_API_KEY` in `app/.env`. Never commit or share that file. Then run:

```bash
BYT_AUTHORIZED_EVIDENCE_BUNDLE=evidence/authorized/bundle.json python3 scripts/dev.py
```

Open **http://127.0.0.1:5173**. The launcher starts the local inspection service, Express API, and Vite UI, and cleans up only its spawned processes on Ctrl-C. Existing listeners are refused rather than replaced.

Try this exact evidence-backed URL:

```text
http://www.telstra-mail-kyc-suite.weebly.com/
```

The other reviewed captures are:

```text
https://support-wallet-ledger-live-login-cd-five.vercel.app/ledger%20form/verify.html/
https://facebook-login-center.vercel.app/
```

**What this does:** loads a reviewed authorized capture locally and composes a new OpenUI interface from its deterministic facts. It does **not** render a target again or create another Monid charge. Unknown URLs return `no_authorized_capture`; demo data is never substituted. Arbitrary live URL inspection would require a new provider authorization and budget.

To use the network-free controlled fixtures instead:

```bash
python3 scripts/dev.py
```

For alternate ports:

```bash
BYT_AUTHORIZED_EVIDENCE_BUNDLE=evidence/authorized/bundle.json \
python3 scripts/dev.py --inspection-port 8788 --app-port 3002 --web-port 5174
```

## Evidence and OpenUI boundaries

- `evidence/authorized/bundle.json` contains reviewed, sanitized findings, sampled exit evidence, image hashes, real Monid run IDs, and reported charges.
- `inspection/authorized.py` serves that bundle read-only with `isControlledDemo: false`. The original authorization, source report, and ledger are preserved locally.
- `scripts/export-authorized-evidence.py` validates real capture integrity before producing approved replay assets. Screenshots were reviewed for public demo use.
- `app/server/` validates deterministic evidence, calls OpenAI-compatible OpenUI with SSE, rejects incompatible compositions, and attaches a persisted read-only inspection Query after streaming.
- OpenUI chooses meaningful layouts: `visual_first`, `field_first`, `gap_first`, and `recovery_first`. It never authors observations, verdicts, routes, costs, or location claims.
- `AUTHORIZED MONID REPLAY` in the record details confirms that the evidence came from existing paid runs without creating new work.
- `PASS_LIMITED` requires sampled Indian-exit evidence, **not** same-session proof or anti-cloaking capability. Password/OTP/payment fields are DOM observations, **not** a fraud verdict.

The default supported free model is selected without silently upgrading to a paid model. Without a key, the deterministic evidence workspace remains available and is explicitly distinguished from generated OpenUI output.

## Product interactions

- Paste/Clear with accessible clipboard feedback
- Editorial result hierarchy with returned screenshot and accessible enlargement
- Share inspection brief using native share when available, with truthful clipboard fallback
- Reporting options for cybercrime, Chakshu within 30 days, and 1930/bank guidance; nothing is submitted by the app
- Recent this session (up to five), with metadata-only `sessionStorage` and a bounded Node cache of 50 bundles for 30 minutes
- Read-only saved evidence/composition restoration, with no duplicate inspection or generation

## Demo and verification

- Original recording: **`artifacts/submission/before-you-tap-demo.mp4`** — **59.33 seconds**, 1280×720, H.264 MP4
- Browser verification: `scripts/verify-authorized-browser.mjs`
- Re-record: `scripts/record-submission-demo.mjs` against a running authorized app
- Walkthrough: `docs/DEMO_SCRIPT.md`

The video uses real authorized C1 evidence, real C2 partial evidence, and genuine live OpenUI composition. It contains no mock inspection results or intercepted model output.

## Verify

```bash
python3 -W error::ResourceWarning -m unittest discover -s inspection/tests -t .
python3 -W error::ResourceWarning -m unittest discover -s spike/tests -t .
npm --prefix app test
npm --prefix app run build
npm --prefix app run test:browser
npm --prefix app run test:service
```

Browser tests use controlled fixtures and intercepted/test-gateway model output. They require Playwright Chromium and free default ports `8787`/`3001`. Set `PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH` to use installed Chrome instead of downloading another browser. Never kill unknown listeners just to make a test pass.

Current verified totals: **25 inspection tests**, **349 spike tests in a clean checkout**, **55 app unit tests**, **12 mock-browser tests**, **5 controlled-service browser tests plus 1 cached-restoration test**. Production build passed. Separately, an actual browser proved **one authorized replay + one genuine OpenUI composition** with the real Monid run ID present.

The original spike run and recovery were real authorized operations, not local mocks. Actual reported charges across the original batch were **$0.008**. Recovery made **zero** new paid calls.
