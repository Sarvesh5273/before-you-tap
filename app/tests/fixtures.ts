import type { Inspection } from "../shared/inspection";

export const screenshot = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";

export function makeInspection(overrides: Partial<Inspection> = {}): Inspection {
  return {
    schemaVersion: 1,
    id: "case_01JABC",
    requestedUrl: "https://suspicious.example/login",
    status: "evidence_captured",
    isControlledDemo: false,
    observedAt: "2026-12-20T08:00:00Z",
    screenshotDataUrl: screenshot,
    fields: [
      { category: "password", rule: "type=password", formAction: "https://suspicious.example/submit" },
      { category: "otp", rule: "autocomplete=one-time-code", formAction: null },
      { category: "payment", rule: "label~cvv", formAction: null },
    ],
    location: {
      level: "sampled",
      adequate: true,
      label: "sampled exit—not same-session confirmation",
      normalizedCountry: "IN",
    },
    missingComponents: [],
    unavailableReason: null,
    notes: ["Field observations describe form structure only."],
    nextActions: [
      { id: "copy_summary", label: "Copy evidence summary", url: null },
      { id: "open_official_resource", label: "Open cybercrime.gov.in", url: "https://cybercrime.gov.in" },
      { id: "new_inspection", label: "Inspect another URL", url: null },
    ],
    ...overrides,
  };
}

export function openUIProgram(id = "case_01JABC", status: "evidence_captured" | "partial_evidence" | "unavailable" = "evidence_captured", composition: "visual_first" | "field_first" | "gap_first" | "recovery_first" = "visual_first") {
  if (status === "unavailable") {
    return `root = Investigation("${id}", "recovery_first", [overview, actions])
overview = EvidenceOverview("${id}")
actions = ActionBar("${id}")`;
  }
  if (status === "partial_evidence") {
    return `root = Investigation("${id}", "gap_first", [overview, gaps, actions, fields, location])
overview = EvidenceOverview("${id}")
gaps = EvidenceGaps("${id}")
actions = ActionBar("${id}")
fields = FieldObservations("${id}")
location = LocationEvidence("${id}")`;
  }
  return `root = Investigation("${id}", "${composition}", [overview, actions, ${composition === "field_first" ? "fields, capture" : "capture, fields"}, location])
overview = EvidenceOverview("${id}")
actions = ActionBar("${id}")
capture = CaptureFrame("${id}")
fields = FieldObservations("${id}")
location = LocationEvidence("${id}")`;
}
