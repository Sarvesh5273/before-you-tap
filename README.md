# Before You Tap

![Before You Tap — Don't tap blind. An authorized Monid capture, sampled Indian exit evidence, and a $0.001 render charge.](docs/media/before-you-tap-banner.png)

**Can you check what a suspicious page asks for before entering anything?** Before You Tap turns reviewed remote-inspection evidence into an editorial investigation workspace. **Monid** provides the captured evidence. **OpenUI** composes the right screen for it—live, while it streams.

**[Watch the real 59-second demo](artifacts/submission/before-you-tap-demo.mp4)** · **[Run the authorized replay](#run-locally)** · **[See the evidence](evidence/authorized/bundle.json)**

[Authorized capture](#authorized-capture--read-the-return) · [Partial evidence](#different-answers-different-screens) · [Run locally](#run-locally) · [Architecture](#architecture) · [Verification](#verification)

## Authorized capture · Read the return

![Authorized evidence workflow: a real Monid-captured login page, DOM observations, sampled location evidence, and the actual run record.](docs/media/authorized-capture.gif)

**Try it:** start the [authorized replay](#run-locally), paste the URL below, and select **Inspect URL**. The returned page asks for a **password and OTP**. Expand **Record, provenance & technical details** to see the real Monid run ID and reported **$0.001** render charge.

```text
http://www.telstra-mail-kyc-suite.weebly.com/
```

This is an **authorized evidence replay**: the reviewed result loads locally; the target is not rendered again and no new Monid charge is created. It is a real inspection from the authorized batch, not a controlled mock.

[Full-size capture](docs/media/authorized-capture.png) · [Read-only replay provider](inspection/authorized.py) · [Verified workflow](scripts/verify-authorized-browser.mjs)

<details>
<summary><strong>Inspect the evidence behind the demo</strong></summary>

The source batch reached **PASS_LIMITED** after recovering valid screenshots from existing run records. Recovery made **zero new paid runs**. The original batch reported **$0.008** across eight successful paid requests; one failed 503 reported $0.

| Case | Monid render run ID | Result | DOM observations |
| --- | --- | --- | --- |
| C1 · Telstra candidate | `01MA9Z395GVFFH073RDBY6KAHV` | Captured | Password, OTP |
| C2 · Ledger candidate | `01MA9Z657KS0DGPCQTC3SA0QYP` | Partial | No matching fields in the returned DOM; missing pre-location/agreement |
| C3 · Facebook candidate | `01MA9Z8NT2Y6V1VNVGEJCBX10Y` | Captured | Password |

The [replay bundle](evidence/authorized/bundle.json) contains sanitized findings, reviewed screenshots and their hashes, location evidence, and run metadata. It does not expose raw quarantine files or credentials.

</details>

## Different answers, different screens

![Partial evidence becomes gap-first: missing location evidence appears beside the retained captured page and factual actions.](docs/media/partial-evidence.gif)

The Ledger case has a real missing pre-location lookup. OpenUI promotes that gap instead of quietly presenting a complete result. An unknown URL produces **`no_authorized_capture`**—it never silently falls back to synthetic data.

**One of four typed compositions is applied to each inspection:**

| Composition | Evidence state | What changes |
| --- | --- | --- |
| **visual_first** | Captured with screenshot and observations | Returned page leads, with a wide visual artifact beside the evidence |
| **field_first** | Findings lead the review | DOM observations change both order and column emphasis |
| **gap_first** | Partial evidence | Missing evidence is promoted before retained observations |
| **recovery_first** | Unavailable or no authorized capture | Only explanation and useful next steps; no empty evidence panels |

[Full-size partial view](docs/media/partial-evidence.png) · [Interface contract](docs/UI_CONTRACT.md)

## Run locally

Requires **Python 3.9+**, **Node.js 20.19+ in the 20.x line or 22.12+**, and npm.

```sh
npm --prefix app ci
test -f app/.env || cp app/.env.example app/.env
```

Set your real `THESYS_API_KEY` in `app/.env`. **Do not commit, print, or share this file.** The supported free model is selected rather than silently using a paid model. Without a key, the deterministic workspace remains available with accurate fallback labeling.

Start the authorized application:

```sh
BYT_AUTHORIZED_EVIDENCE_BUNDLE=evidence/authorized/bundle.json python3 scripts/dev.py
```

Open **http://127.0.0.1:5173** and paste the C1 URL above. The launcher starts the Python evidence service, Express API, and Vite UI, and stops only its spawned processes on Ctrl-C. Existing listeners are never replaced.

To use the network-free controlled fixtures instead, omit the bundle variable:

```sh
python3 scripts/dev.py
```

If your default ports are occupied:

```sh
BYT_AUTHORIZED_EVIDENCE_BUNDLE=evidence/authorized/bundle.json \
python3 scripts/dev.py --inspection-port 8788 --app-port 3002 --web-port 5174
```

Then open **http://127.0.0.1:5174**.

## What a result means

| On screen | What it tells you |
| --- | --- |
| **Evidence captured** | Usable screenshot, parseable HTML, completed field extraction, and adequate sampled exit evidence were returned. |
| **Partial evidence** | Some observations were obtained, but named components—such as location evidence—are incomplete. Retained observations stay visible. |
| **Unavailable** | No complete inspection result is available. No form findings, screenshot, or location conclusion is invented. |
| **Sampled exit · IN** | Before/after location lookups returned **IN**. This is **sampled exit—not same-session confirmation**. |
| **AUTHORIZED MONID REPLAY** | This exact result came from an existing paid run. The replay makes no new inspection or charge. |

Password, OTP, and payment fields are **DOM observations, not fraud verdicts**. Source targets are feed-reported candidates, not independently confirmed scams or India-targeted pages. **Anti-cloaking is not demonstrated.**

## Architecture

```mermaid
flowchart LR
    User["Paste URL → Inspect"] --> API["Express /api/inspect"]
    API --> Provider{"Evidence source"}
    Provider -->|explicit replay variable| Bundle["Reviewed authorized bundle"]
    Provider -->|default| Fixtures["Network-free controlled fixtures"]
    Bundle --> Facts["Deterministic fields, image, location, gaps, run ID, charge"]
    Fixtures --> Facts
    Facts --> Server["Schema validation + saved inspection"]
    Server --> Gateway["OpenUI gateway · streamed composition"]
    Gateway --> Validated["Typed layout validation"]
    Validated --> Query["Persisted read-only inspection Query"]
    Query --> Workspace["Editorial investigation workspace"]
    Workspace --> Actions["Share · Reporting options · Read-only recents"]
```

- **`app/`** — React interface, typed OpenUI catalog, streamed rendering, accessible actions, evidence sharing, and bounded read-only recents.
- **`inspection/`** — Python standard-library service with explicit **authorized replay** and **controlled demo** modes.
- **`scripts/`** — evidence export, local launcher, real-browser verification, and screen recording.
- **`spike/`** — original authorized validation workflow, quote schema compatibility, recovery logic, and local mock tests.

The model composes layout, not facts. Deterministic code owns observed fields, state classification, image bytes, location claims, run IDs, reported costs, official routes, privacy, and failure behavior.

## Verification

```sh
python3 -W error::ResourceWarning -m unittest discover -s inspection/tests -t .
python3 -W error::ResourceWarning -m unittest discover -s spike/tests -t .
npm --prefix app test
npm --prefix app run build
npm --prefix app run test:browser
npm --prefix app run test:service
```

**Verified:** 25 inspection tests · 349 spike tests with one intentional authorization-state skip · 55 app unit tests · 12 mock-browser checks · 5 controlled-service checks plus 1 cached-restoration check · production build and launcher smoke.

Browser tests use controlled fixtures and intercepted/test-gateway compositions. Supported port overrides and `PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH` can be used when listeners are occupied or Playwright Chromium is not downloaded.

To prove the **actual** authorized replay and **real OpenUI** generation, start the app with the bundle variable, then run:

```sh
node scripts/verify-authorized-browser.mjs
```

That check requires your local OpenUI key and confirms a real screenshot, actual Monid run ID, one inspection replay, and one genuine composition. Do not confuse it with the injected-test suites. [Full verification record](docs/VALIDATION.md#v24-authorized-evidence-replay-and-real-openui-verification).

## Implementation and submission assets

| Asset | What it contains |
| --- | --- |
| [Interface contract](docs/UI_CONTRACT.md) | Typed compositions, state rules, actions, accessibility, and layout behavior |
| [Evidence bundle](evidence/authorized/bundle.json) | Reviewed real capture facts, run IDs, charges, locations, and image hashes |
| [Demo walkthrough](docs/DEMO_SCRIPT.md) | Exact recorded sequence and evidence provenance |
| [Submission checklist](docs/SUBMISSION_CHECKLIST.md) | Completed release gates and remaining public actions |
| [Validation log](docs/VALIDATION.md) | Historical milestones and the V24 real-evidence verification |
| [`before-you-tap-demo.mp4`](artifacts/submission/before-you-tap-demo.mp4) | Final **59.33-second**, 1280×720 H.264 recording using authorized evidence and real OpenUI |

Target **Application** and select **Best Use of Monid** for bonus consideration. Before submitting: publish the repository/package, upload the video to YouTube or Loom, and make the required **public X or LinkedIn post tagging OpenUI** with the build link.

Officially verified close: **2026-12-21 at 1:29 PM IST** (2026-12-20 at 11:59 PM PT). Reconfirm the schedule at [Burn The Chat](https://www.burnthechat.com) before submitting.
