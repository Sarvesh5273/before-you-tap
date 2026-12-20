# Before You Tap — recorded submission demo

**Target:** Burn The Chat Application + Best Use of Monid  
**Final asset:** `artifacts/submission/before-you-tap-demo.mp4`  
**Verified duration:** **59.33 seconds** · 1280×720 · H.264 MP4

This export is already recorded and reviewed. It uses the real application, **reviewed authorized Monid evidence**, and **genuine OpenUI generation** through the configured model. It does not use controlled inspection responses or intercepted model output.

## Recording sequence

| Segment | What judges see | What it proves |
|---|---|---|
| **0:00–0:08** | “DON'T TAP BLIND.” title and the editorial landing | Product-owned identity, not an AI chat wrapper |
| **0:08–0:18** | Enter the authorized Telstra candidate URL and select **Inspect URL** | One explicit user action starts the evidence workflow |
| **0:18–0:33** | The returned page and password/OTP observations, screenshot enlargement and close | Real Monid-captured pixels and DOM findings presented in the OpenUI investigation layout |
| **0:33–0:40** | Reporting options and the expanded provenance record | Useful official next actions plus actual run ID and reported charge |
| **0:40–0:47** | New inspection with the authorized Ledger candidate; the partial evidence composition | `gap_first` promotes missing location evidence without discarding the actual capture |
| **0:47–0:51** | Share inspection brief and its actual outcome | A deterministic action—with no invented facts in the shared brief |
| **0:51–0:59** | Real capture / sampled Indian exit and the final OpenUI message | Monid’s role and the exact evidence boundary |

Approximate segment timing may vary slightly after video encoding; the export itself is authoritative.

## Provenance to retain

- C1 run: `01MA9Z395GVFFH073RDBY6KAHV`, reported render charge **$0.001**.
- C2 partial case comes from the same authorized batch; it demonstrates a real missing pre-location lookup.
- Original batch: **PASS_LIMITED** after artifact recovery. Recovery created **zero new paid runs**.
- Replay reuses reviewed evidence; it never rerenders the target URL or silently charges the user.
- `sampled exit—not same-session confirmation`; **anti-cloaking is not demonstrated**.
- Password, OTP, and payment fields are observations, not fraud detection.

## Reproduce the recording

Start the authorized application:

```bash
BYT_AUTHORIZED_EVIDENCE_BUNDLE=evidence/authorized/bundle.json python3 scripts/dev.py
```

Then in another terminal:

```bash
PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
node scripts/record-submission-demo.mjs
```

Convert the resulting WebM using the same settings recorded in project history. Keep the final MP4 and reviewed contact sheet; raw WebM takes are not part of the submission package.

## Before public upload

- Watch the complete final MP4, not only the recorder logs.
- Confirm there are no API keys, `.env` contents, credentials in URL query strings, personal data, cookies, or private messages.
- Check that source/provenance badges never equate replay with a new live paid inspection.
- Keep the reporting action truthful: the application opens official resources but submits nothing itself.
- Verify the upload URL publicly, logged out, before attaching it to the entry.
