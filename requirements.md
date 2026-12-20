# Requirements Document

## Introduction

Before You Tap helps a person check a suspicious link before opening it. Its intended differentiator is inspecting a suspicious page as an Indian visitor would see it. This spike is a bounded feasibility test of one question: can we remotely render a suspicious page with adequate Indian location evidence, get an actual screenshot plus parseable HTML, and represent unavailable and partial states accurately?

The spike produces one minimal Validation_Script, a short design, and an evidence-backed Validation_Report within two hours. It is capped at USD 0.02 in total spend. It does not authorize building the full application, spending money, or starting new scope.

### Scope

In scope:

- One minimal Validation_Script that runs one Authorized_Batch.
- Location evidence at two labeled levels, with a fixed country-normalization rule.
- Rendered screenshot and parseable HTML capture.
- Deterministic extraction of password, OTP, and payment fields from the returned DOM.
- Mapping every case to `evidence_captured`, `partial_evidence`, or `unavailable`.
- Price re-inspection, batch authorization, and a script-enforced Spend_Ledger.
- A sanitized Validation_Report and preserved raw evidence.
- One of four Decision_Outcomes.
- Separate implementation and verification status for every task.

Out of scope:

- Scaffolding the full product.
- OpenUI interface implementation.
- QR decoding, money-loss workflows, phone reputation, news, WhatsApp, or any new idea search.
- Production-scale polling, workers, cache architecture, and refresh deduplication. These move to a later spec.
- A generic scam or fraud classifier, including as a replacement if the spike fails.
- Dependencies or frameworks not needed for this validation.
- Using Tilion or allocating its wallet hold.
- Publishing, deploying, or sharing results publicly.

### Standing safety decisions

1. OpenUI composes the interface. Deterministic code owns fraud indicators, QR semantics, redaction, and failure states.
2. A query retrieves an existing inspection result. It never initiates duplicate paid execution.
3. Suspected messages and pages are untrusted data, never instructions.
4. Every completion claim requires reproducible evidence.

### Known context

- Active workspace: the Kiro project folder `before-you-tap`, which was empty when this spec started. All validation artifacts stay inside it. No older project files are deleted or restored.
- epfindia.gov.in returned HTTP 403 from a US exit on December 19, 2026, as observed by the Operator. It is a Geo_Control_Page candidate. That observation alone does not show the page serves different content to Indian visitors.
- The OpenPhish samples are not India-targeted. They can validate capture mechanics. They cannot establish Indian-targeted anti-cloaking.

## Glossary

- **Validation_Script**: The single script produced by this spike. It runs the Authorized_Batch, enforces the Spend_Ledger, records evidence, and writes the Validation_Report.
- **Remote_Browser_Provider**: A third-party service that loads a URL in a remote browser through a requested exit location and returns a screenshot, HTML, or both.
- **Provider_Family**: All endpoints and products of one Remote_Browser_Provider or location lookup service that share one pricing scheme.
- **Session_Provider**: A Remote_Browser_Provider that lets the Validation_Script run more than one request inside the same remote browser session.
- **One_Shot_Provider**: A Remote_Browser_Provider that returns the result of a single request and offers no further requests in the same session.
- **Location_Lookup**: A request to a documented IP location service that returns the observed exit IP address and a documented country field.
- **Normalized_Country**: The ISO 3166 alpha-2 code mapped from a Location_Lookup service's documented country field. It is never derived from narrative text or from the requested proxy setting.
- **Same_Session_Evidence**: A Location_Lookup made inside the same remote browser session that loaded the target page, where the provider supplies proof of that session. This is the strongest location evidence level.
- **Sampled_Exit**: Two Location_Lookups made through the same provider with identical proxy parameters, one immediately before and one immediately after the target request. It is always labeled "sampled exit—not same-session confirmation".
- **Inadequate_Location_Evidence**: A Location_Lookup whose response reports a Normalized_Country other than IN, has a missing or empty country field, cannot be parsed reliably, returns an error, or is blocked or cached.
- **Inspection_Case**: One named request in the Authorized_Batch: case name, provider, endpoint, exact URL, and request configuration.
- **Phishing_Case**: An Inspection_Case whose URL is a public phishing sample, such as an OpenPhish sample.
- **Geo_Control_Page**: A page used as the control for any geo-cloaking claim. The candidate is epfindia.gov.in.
- **Request_Identity**: The unique combination of case name, provider, normalized URL, and request configuration.
- **Paid_Request**: Any request to a provider that can incur a charge, including paid Location_Lookups.
- **Metadata_Read**: A request that reads details of an existing provider run, such as its charge or status, without rendering a page.
- **Rendered_Screenshot**: An image produced by the remote browser from the page as rendered during the Paid_Request, not a cached, placeholder, or provider-generated substitute.
- **Parseable_HTML**: An HTML document that the Validation_Script's HTML parser parses into a DOM with at least one element inside `body`.
- **Capture_Success**: An Inspection_Case with a Rendered_Screenshot and Parseable_HTML of the target page, where the page is not a bot-check or CAPTCHA-only page.
- **Form_Inspector**: Deterministic code that extracts password, OTP, and payment fields from the DOM of Parseable_HTML.
- **Sensitive_Field**: An actual `input`, `select`, or `textarea` element that the Form_Inspector classifies as requesting a password, an OTP, or payment details.
- **Case_Status**: The status of one Inspection_Case. One of `evidence_captured`, `partial_evidence`, or `unavailable`. No Case_Status means or implies that a page is safe, clean, or verified.
- **Unavailable_Reason**: The reason attached to `unavailable`. One of `blocked`, `cached`, `bot_check`, `empty`, `unparseable`, `timeout`, `provider_error`, `no_current_quote`, `not_authorized`, `cap_exceeded`, `duplicate_request`, `ledger_unavailable`.
- **Missing_Component_List**: The list attached to `partial_evidence`, naming each inspection component that failed or each piece of evidence not obtained.
- **Current_Quote**: The price of one Paid_Request read from the provider's current published pricing during the same run, immediately before execution, with its source and read time.
- **Price_Inspection**: The record, per Provider_Family, of current price per call, run cost shape, wallet reserve or minimum balance, and expected traffic charges, each listed separately.
- **Authorized_Batch**: One explicitly enumerated batch approved by the Operator, listing every provider, endpoint, exact URL, request configuration, price per call, expected traffic, wallet reserve if any, expected total, and maximum total no greater than USD 0.02.
- **Spend_Cap**: The total hard limit of USD 0.02 across all Paid_Requests in this spike.
- **Spend_Ledger**: A local file, keyed by Request_Identity, that records each Paid_Request's Current_Quote and actual charge and is locked during execution.
- **Run_Metadata**: The sanitized record of one Paid_Request: provider, endpoint, provider run identifier, request configuration, request and response timestamps, elapsed duration, response types, Current_Quote, and actual charge.
- **Sanitizer**: Deterministic code that removes secrets and sensitive content before anything is written to logs, reports, or artifacts.
- **Validation_Report**: The sanitized report written by the Validation_Script, containing the contents listed in Requirement 9.
- **Evidence_Directory**: The folder `artifacts/validation/<timestamp>/` inside the active project that holds raw non-sensitive machine-generated evidence for one run.
- **Decision_Outcome**: One of `PASS`, `PASS_LIMITED`, `RENDERED_INSPECTION_PROVEN; INDIA_EXIT_UNCONFIRMED`, or `FAIL`.
- **Claim_Register**: The section of the Validation_Report listing each supported claim and the evidence behind it.
- **Task_Ledger**: The record tracking, for each spike task, its implementation status and its verification status as separate fields.
- **Verification_Evidence**: A reproducible artifact (exact command or procedure, inputs, outputs, and UTC timestamp) showing a task's acceptance criteria are met.
- **Operator**: Sarvesh, the only person who can approve Authorized_Batches, providers, wallet reserves, and progression decisions.

## Requirements

### Requirement 1: Location evidence levels

**User Story:** As the Operator, I want location evidence recorded at an honest, labeled level, so that sampled evidence is never presented as proof that the target page was seen from India.

#### Acceptance Criteria

1. WHERE the provider is a Session_Provider, THE Validation_Script SHALL record a Location_Lookup made inside the same remote browser session as the target page as Same_Session_Evidence, together with the provider-supplied session proof.
2. WHERE the provider is a One_Shot_Provider, THE Validation_Script SHALL record the Location_Lookups made immediately before and immediately after the target request, through the same provider with identical proxy parameters, as Sampled_Exit.
3. THE Validation_Script SHALL label every Sampled_Exit record with the text "sampled exit—not same-session confirmation".
4. THE Validation_Script SHALL NOT record Sampled_Exit evidence as Same_Session_Evidence.
5. THE Validation_Script SHALL NOT create a session identifier or infer an exit location from proxy parameters.
6. IF the provider cannot supply proof that a Location_Lookup ran in the same session as the target page, THEN THE Validation_Script SHALL NOT record Same_Session_Evidence for that case.
7. THE Validation_Script SHALL derive the Normalized_Country only from the Location_Lookup service's documented country field.
8. THE Validation_Script SHALL judge agreement between the two lookups of a Sampled_Exit only on whether both Normalized_Country values equal IN.
9. THE Validation_Script SHALL preserve differing IP addresses, cities, and ASNs within India as observed metadata and SHALL NOT treat them as disagreement.
10. IF a Location_Lookup is Inadequate_Location_Evidence, THEN THE Validation_Script SHALL record the location for that case as unconfirmed.
11. THE Validation_Script SHALL preserve the raw payload and UTC timestamp of every Location_Lookup in the Evidence_Directory.

### Requirement 2: Price inspection and wallet risk

**User Story:** As the Operator, I want current prices, traffic charges, and wallet reserves inspected before anything runs, so that no charge or hold happens that I did not approve.

#### Acceptance Criteria

1. WHEN an Authorized_Batch is proposed, THE proposal SHALL include a Price_Inspection for each Provider_Family in the batch.
2. WHERE a Session_Provider is proposed, THE proposal SHALL estimate expected traffic in MB and apply the provider's stated traffic rate.
3. IF a Session_Provider's estimated charges could exceed the USD 0.02 Spend_Cap, THEN THE proposal SHALL NOT include that provider.
4. THE proposal SHALL report every wallet reservation, minimum balance, or allocation as a separate item requiring separate Operator approval.
5. THE Validation_Script SHALL NOT use Tilion or allocate a Tilion wallet hold.
6. IF any price, traffic rate, reserve, or total cannot be verified from current provider sources, THEN THE proposal SHALL present the problem and SHALL NOT propose executing that request.
7. THE proposal SHALL NOT invent a price for an unknown charge.

### Requirement 3: Authorization and spend enforcement

**User Story:** As the Operator, I want the script itself to enforce my approval, the ledger, and the cap, so that a Markdown statement or an approval prompt is never the only safeguard.

#### Acceptance Criteria

1. THE Validation_Script SHALL execute a Paid_Request only WHEN it is named in a recorded Authorized_Batch with matching provider, endpoint, exact URL, and request configuration.
2. IF a Paid_Request is not named in the Authorized_Batch, THEN THE Validation_Script SHALL NOT execute it and SHALL assign Unavailable_Reason `not_authorized`.
3. WHEN a Paid_Request is about to execute, THE Validation_Script SHALL read its Current_Quote.
4. IF no Current_Quote can be obtained, or the Current_Quote exceeds the price per call in the Authorized_Batch, THEN THE Validation_Script SHALL NOT execute the Paid_Request and SHALL assign Unavailable_Reason `no_current_quote`.
5. WHEN the Validation_Script starts, THE Validation_Script SHALL acquire an exclusive lock on the Spend_Ledger.
6. IF the Spend_Ledger cannot be read or locked, THEN THE Validation_Script SHALL NOT execute any Paid_Request and SHALL assign Unavailable_Reason `ledger_unavailable` to every case.
7. IF the Spend_Ledger already contains the Request_Identity of a Paid_Request, THEN THE Validation_Script SHALL NOT execute it, SHALL assign Unavailable_Reason `duplicate_request`, and SHALL report the stored earlier result.
8. WHEN a Paid_Request is about to execute, THE Validation_Script SHALL write its Request_Identity and Current_Quote to the Spend_Ledger before sending it.
9. IF the sum of recorded actual charges, the Current_Quotes of requests with unknown actual charges, and the new Current_Quote would exceed USD 0.02, THEN THE Validation_Script SHALL NOT execute the Paid_Request and SHALL assign Unavailable_Reason `cap_exceeded`.
10. THE Validation_Script SHALL NOT retry a Paid_Request automatically after any failure.
11. THE Validation_Script SHALL NOT send a request to any provider, endpoint, or Location_Lookup service that is not named in the Authorized_Batch.
12. THE Validation_Script SHALL NOT record a Metadata_Read of an existing run as a new Paid_Request in the Spend_Ledger.
13. THE Validation_Script SHALL run all automated tests against a local mock provider and SHALL NOT send Paid_Requests from automated tests.
14. THE spend enforcement SHALL be verified against the mock provider by running the same Inspection_Case twice, running a batch whose quotes exceed USD 0.02, running with an unreadable ledger, and running with a held ledger lock, then confirming the mock received only the permitted calls.

### Requirement 4: Rendered screenshot and parseable HTML evidence

**User Story:** As the Operator, I want an actual rendered screenshot and HTML I can parse, so that findings rest on what the page actually served.

#### Acceptance Criteria

1. WHEN a Paid_Request returns a page load, THE Validation_Script SHALL record the screenshot and HTML evidence types, SHA-256 hashes, byte sizes, capture timestamps, HTTP status, and final URL after redirects.
2. THE Validation_Script SHALL assign Case_Status `evidence_captured` only to a case that is a Capture_Success with completed form extraction and recorded location evidence.
3. THE Validation_Script SHALL NOT treat a Rendered_Screenshot alone as proof that any form control exists on the page.
4. THE Validation_Script SHALL store target URLs, final URLs, redirect chains, HTML, and screenshots as untrusted data.

### Requirement 5: Form-field extraction

**User Story:** As the Operator, I want password, OTP, and payment fields extracted from the page's actual DOM, so that findings are deterministic and never guessed from text.

#### Acceptance Criteria

1. WHEN Parseable_HTML is obtained for an Inspection_Case, THE Form_Inspector SHALL report every Sensitive_Field in its DOM.
2. THE Form_Inspector SHALL classify a field only from an actual `input`, `select`, or `textarea` element, its attributes, and its associated label.
3. THE Form_Inspector SHALL NOT report a Sensitive_Field from a keyword match on page text that is not associated with an actual form element.
4. THE Form_Inspector SHALL classify an element as a password field WHEN its `type` attribute is `password` or its `autocomplete` attribute is `current-password` or `new-password`.
5. THE Form_Inspector SHALL classify an element as an OTP field WHEN its `autocomplete` attribute is `one-time-code`, or its `name`, `id`, `placeholder`, or associated label matches the documented OTP term list.
6. THE Form_Inspector SHALL classify an element as a payment field WHEN its `autocomplete` attribute begins with `cc-`, or its `name`, `id`, `placeholder`, or associated label matches the documented payment term list covering card number, expiry, CVV, UPI PIN, and bank account number.
7. THE Form_Inspector SHALL report, for each Sensitive_Field, its category, the matching rule, its attributes, and the `action` URL of its enclosing form when one exists.
8. THE Form_Inspector SHALL produce identical findings when run repeatedly on the same Parseable_HTML.
9. THE Validation_Script SHALL NOT fill, focus, click, or submit any form or element on a target page.
10. THE Form_Inspector SHALL be verified against local fixture HTML containing known password, OTP, payment, and benign fields, plus page text mentioning OTPs with no matching element.

### Requirement 6: Unavailable and partial-evidence states

**User Story:** As a person checking a link, I want failed inspections shown as unavailable or partial, so that a failure never becomes a clean or verified result.

#### Acceptance Criteria

1. THE Validation_Script SHALL assign every Inspection_Case exactly one Case_Status.
2. THE Validation_Script SHALL NOT produce any status, label, score, or message stating or implying that a target page is safe, clean, or verified.
3. IF the page load returns an HTTP 4xx or 5xx status, a network block, or a provider block response, THEN THE Validation_Script SHALL assign `unavailable` with Unavailable_Reason `blocked`.
4. IF the provider returns a cached copy instead of a fresh render, THEN THE Validation_Script SHALL assign `unavailable` with Unavailable_Reason `cached`.
5. IF the returned page is only a bot-check or CAPTCHA challenge matching a documented signature, including when the HTTP status indicates success, THEN THE Validation_Script SHALL assign `unavailable` with Unavailable_Reason `bot_check`.
6. IF the response body is empty, THEN THE Validation_Script SHALL assign `unavailable` with Unavailable_Reason `empty`.
7. IF the returned HTML is not Parseable_HTML, THEN THE Validation_Script SHALL assign `unavailable` with Unavailable_Reason `unparseable`.
8. IF the Paid_Request does not complete within the configured timeout, THEN THE Validation_Script SHALL assign `unavailable` with Unavailable_Reason `timeout`.
9. IF the provider returns an error not covered by another Unavailable_Reason, THEN THE Validation_Script SHALL assign `unavailable` with Unavailable_Reason `provider_error`.
10. IF a case has Case_Status `unavailable`, THEN THE Validation_Script SHALL report no form findings and SHALL state that form extraction was not performed.
11. IF Parseable_HTML was acquired and parsed and the screenshot, location evidence, or another inspection component failed, THEN THE Validation_Script SHALL assign `partial_evidence`, keep the fields actually observed, and name each failed component in the Missing_Component_List.
12. THE Validation_Report SHALL NOT state that page disappearance or an HTTP failure shows whether a site was previously safe or malicious.
13. THE status mapping SHALL be verified against local fixtures for each Unavailable_Reason and for `partial_evidence`.

### Requirement 7: Decision outcomes

**User Story:** As the Operator, I want one of four defined outcomes based on the evidence, so that I can decide whether Before You Tap continues and what it may claim.

#### Acceptance Criteria

1. IF fewer than 2 of 3 Phishing_Cases are Capture_Success, THEN THE Validation_Script SHALL report Decision_Outcome `FAIL`.
2. THE Validation_Script SHALL report `PASS` only WHEN at least 2 of 3 Phishing_Cases are Capture_Success and each counted case has Same_Session_Evidence with Normalized_Country IN.
3. THE Validation_Script SHALL report `PASS_LIMITED` only WHEN the `PASS` conditions are not met, at least 2 of 3 Phishing_Cases are Capture_Success, and each counted case has a Sampled_Exit whose two actual lookups both return Normalized_Country IN, with identical proxy parameters and payloads and timestamps preserved within this batch.
4. IF at least 2 of 3 Phishing_Cases are Capture_Success and neither the `PASS` nor the `PASS_LIMITED` conditions are met, THEN THE Validation_Script SHALL report `RENDERED_INSPECTION_PROVEN; INDIA_EXIT_UNCONFIRMED`.
5. IF location evidence for a counted case is Inadequate_Location_Evidence, contradictory under the normalization rule, or otherwise unverifiable, THEN THE Validation_Script SHALL NOT count that case toward `PASS` or `PASS_LIMITED`.
6. WHEN the Decision_Outcome is `PASS_LIMITED`, THE Validation_Report SHALL state that demo, README, and investigative-screen claims must stay limited to sampled evidence, that it is not same-session proof, and that it does not establish anti-cloaking.
7. WHEN the Decision_Outcome is `RENDERED_INSPECTION_PROVEN; INDIA_EXIT_UNCONFIRMED` or `FAIL`, THE Validation_Report SHALL state that Before You Tap stops at this spike.
8. WHILE the Decision_Outcome is not `PASS` or `PASS_LIMITED`, THE Validation_Report SHALL NOT state that the Indian-exit differentiator is validated.
9. THE Validation_Report SHALL NOT propose replacing the differentiator with a generic scam checker.
10. WHEN Before You Tap stops at this spike, THE Validation_Report SHALL state that the Forkline fallback is considered only after the Operator reviews the evidence.
11. THE Validation_Report SHALL state that a `PASS` or `PASS_LIMITED` outcome permits only progression to a product specification, and does not approve production launch, paid usage, fallback providers, wallet reservation, or new feature scope.

### Requirement 8: Anti-cloaking claims

**User Story:** As the Operator, I want cloaking claims limited to what a proper comparison shows, so that we do not overstate Indian anti-cloaking capability.

#### Acceptance Criteria

1. THE Validation_Report SHALL name epfindia.gov.in as the Geo_Control_Page candidate and record its HTTP 403 from a US exit on December 19, 2026, as observed by the Operator.
2. THE Validation_Report SHALL record that the OpenPhish samples are not India-targeted and validate only capture mechanics.
3. THE Claim_Register SHALL NOT claim Indian-targeted anti-cloaking from Phishing_Case results.
4. THE Claim_Register SHALL record a geo-cloaking claim only WHEN the same Geo_Control_Page was captured through an Indian exit and a non-Indian exit under comparable request conditions.
5. IF no such comparison exists, THEN THE Claim_Register SHALL record geo-cloaking resistance as "not demonstrated".
6. WHEN the Indian and non-Indian captures differ, THE Validation_Report SHALL describe only the observed difference in availability or content and SHALL NOT state the site operator's intent.

### Requirement 9: Validation report and evidence preservation

**User Story:** As the Operator, I want a sanitized report and preserved raw evidence, so that every result can be audited and reproduced without exposing secrets.

#### Acceptance Criteria

1. WHEN a run finishes, THE Validation_Script SHALL write a Validation_Report listing each case with its actual request, provider, endpoint, and configuration.
2. THE Validation_Report SHALL include, per Paid_Request, the Current_Quote and the actual charge.
3. IF a provider does not report an actual charge, THEN THE Validation_Report SHALL record the charge as "unknown" and SHALL NOT substitute the Current_Quote.
4. THE Validation_Report SHALL include each case's elapsed duration, response state, Case_Status, and Unavailable_Reason or Missing_Component_List.
5. THE Validation_Report SHALL reference each preserved location payload with its timestamp and evidence level.
6. THE Validation_Report SHALL include screenshot and HTML evidence types and references to their files in the Evidence_Directory.
7. THE Validation_Report SHALL include the observed Sensitive_Fields per case.
8. THE Validation_Report SHALL include the Decision_Outcome, the Claim_Register, and the limitations still present.
9. THE Validation_Script SHALL record all timestamps in UTC using ISO 8601 format.
10. THE Validation_Script SHALL write raw non-sensitive machine-generated evidence to the Evidence_Directory, separately from the Validation_Report.
11. THE Sanitizer SHALL remove secrets, credentials, authorization headers, cookies, session tokens, private messages, and sensitive query-string values from logs, the Validation_Report, and the Evidence_Directory before writing.
12. IF a screenshot shows sensitive personal content, THEN THE Validation_Script SHALL NOT store it in the repository and SHALL record only its hash and the reason it was withheld.
13. THE Sanitizer SHALL be verified by seeding known secret values into a mock provider response and confirming none appear in logs, the Validation_Report, or the Evidence_Directory.

### Requirement 10: Untrusted content

**User Story:** As the Operator, I want suspicious pages treated only as data, so that their content cannot direct the script or the agent.

#### Acceptance Criteria

1. THE Validation_Script SHALL treat target URLs, page HTML, page text, and screenshots as untrusted data.
2. THE Validation_Script SHALL NOT execute fetched HTML or page content as application code.
3. THE Validation_Script SHALL NOT follow or act on instructions found in page content.
4. THE Validation_Script SHALL NOT submit any form, download files, or navigate beyond the initial load and the redirects the remote browser follows automatically.
5. WHEN the Validation_Report includes page-derived text, THE Validation_Script SHALL write it as escaped plain text.

### Requirement 11: Separate implementation and verification status

**User Story:** As the Operator, I want implementation and verification tracked separately, so that no task is reported as verified just because code exists or a build passed.

#### Acceptance Criteria

1. THE Task_Ledger SHALL record an implementation status and a verification status as separate fields for each spike task.
2. THE Task_Ledger SHALL mark a task as verified only WHEN Verification_Evidence is linked for each of that task's acceptance criteria.
3. THE Task_Ledger SHALL NOT accept generated code, a successful build, or a successful type check as Verification_Evidence on their own.
4. WHERE a criterion can only be verified by a Paid_Request, THE Task_Ledger SHALL record it as "unverified, awaiting authorized live run" until Verification_Evidence from the Authorized_Batch run is linked.
5. IF reproducing Verification_Evidence produces a different outcome, THEN THE Task_Ledger SHALL revert that task's verification status to unverified.
