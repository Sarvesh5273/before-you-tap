# Final controlled acceptance

## Decision

**CONTROLLED SHIP.** Every controlled acceptance check now passes, including all measured 44×44 targets. No controlled release blocker remains in this final closeout.

This decision does not certify a live model, live provider capture, Indian exit, anti-cloaking capability, or Best Use of Monid evidence. Only the two external live-verification gates below remain.

The final change was limited to target sizing, so redundant full unit/service-suite runs were not repeated. Verification rebuilt the current app and reran the focused acceptance, black-box API, and both affected browser suites. No live operation or credential/secret access occurred.

## Exact closeout results

| Check | Passed | Failed | Skipped | Result |
|---|---:|---:|---:|---|
| Production build | 1 | 0 | 0 | `npm run build`: OpenUI generation, both TypeScript checks, and Vite build completed. |
| Focused final acceptance | 6 | 0 | 0 | `Final acceptance probes: 6 passed, 0 failed, 0 skipped`. |
| Black-box inspection API + validator | 26 | 0 | 1 | `Ran 27 tests ... OK (skipped=1)`. Only live-only `test_non_demo_label` was skipped because `INSPECTION_LIVE_URL` was unset. |
| Mock browser regression | 8 | 0 | 0 | All current `workspace.spec.ts` checks passed, including four-state axe scans. |
| Real-Python-service browser regression | 5 | 0 | 0 | All current `service.spec.ts` checks passed against the rebuilt app and controlled Python inspection service. |

Browser checks used the installed Google Chrome executable with controlled fixtures and intercepted/injected OpenUI composition. No real model gateway was contacted.

## Final acceptance gates

| Gate | Current result | Evidence |
|---|---|---|
| 44×44 targets | **PASS** | Both focused 44px audits passed for every visible enabled input, button, link, and summary control. This includes the responsive URL input, modal Close, footer resource link, and action-bar controls. |
| GET wrong-method behavior | **PASS** | Real API returned 405 with `Allow: POST`; the other wrong-method checks also passed. |
| Modal focus | **PASS** | Tab and Shift+Tab remained inside the screenshot dialog; Escape restored focus to its opener. |
| Contrast | **PASS** | Mock browser axe scans reported no WCAG A/AA violations for landing, captured, partial, or unavailable states. |
| OpenUI SSE and renderer state | **PASS (intercepted)** | Delayed deltas produced the renderer's `streaming` state followed by `complete`, with the generated persisted record restored. |
| Persisted read-only Query | **PASS** | The read-back Query completed with exactly one `/api/inspect` POST and no duplicate inspection. |
| State-specific panels | **PASS** | Unavailable omitted empty evidence panels; partial and captured retained only their available evidence and actions. |
| First-viewport mobile actions | **PASS** | At 390×844, measured action controls met 44×44 and their vertical bounds were within the first viewport. |
| Loading and stop-waiting copy | **PASS** | No fabricated remote-page execution or progress percentage; stop-waiting explicitly limited its effect to browser waiting and restored input focus. |
| Anti-cloaking limitation | **PASS** | Results and summaries retained “Geo-cloaking / anti-cloaking: not demonstrated.” Sampled wording stayed explicitly non-same-session. |

## Remaining external verification gates

1. **Live OpenUI verification.** Current SSE/server behavior is covered with injected or intercepted gateway responses. Actual OpenUI Gateway availability, protocol compatibility, generated output validity, and end-to-end behavior with separately supplied configuration remain unverified. No live model claim is made.
2. **Live Monid and inspection-evidence verification.** Controlled Python fixtures are not live captures. Authorized real artifacts, provider receipts/quotes/costs, real response extraction, sampled Indian-exit facts, and the resulting permitted evidence outcome remain unverified. No same-session or anti-cloaking claim is supported; geo-cloaking/anti-cloaking remains not demonstrated.

## Closeout audit

- QA-owned app and Python service processes were stopped.
- QA test artifacts were removed after recording results.
- No secret values, environment contents, provider credentials, live model responses, or paid operations were read or produced.
- This controlled-ship assessment must be rerun after any subsequent application or service change and does not replace a public-package review or the external gates above.
