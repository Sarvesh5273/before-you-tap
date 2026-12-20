import { z } from "zod/v4";

export const fieldCategorySchema = z.enum(["password", "otp", "payment"]);
export const inspectionStatusSchema = z.enum([
  "evidence_captured",
  "partial_evidence",
  "unavailable",
]);

export const sensitiveFieldSchema = z.strictObject({
  category: fieldCategorySchema,
  rule: z.string(),
  formAction: z.string().nullable(),
});

export const locationEvidenceSchema = z.strictObject({
  level: z.enum(["sampled", "unconfirmed"]),
  adequate: z.boolean(),
  label: z.string(),
  normalizedCountry: z.string().nullable(),
});

export const nextActionSchema = z.strictObject({
  id: z.enum(["copy_summary", "open_official_resource", "new_inspection"]),
  label: z.string(),
  url: z.string().nullable(),
});

export const inspectionSchema = z.strictObject({
  schemaVersion: z.literal(1),
  id: z.string().min(1),
  requestedUrl: z.string().min(1),
  status: inspectionStatusSchema,
  isControlledDemo: z.boolean(),
  observedAt: z.iso.datetime({ offset: true }).nullable(),
  screenshotDataUrl: z.string().nullable(),
  fields: z.array(sensitiveFieldSchema),
  location: locationEvidenceSchema.nullable(),
  missingComponents: z.array(z.string()),
  unavailableReason: z.string().nullable(),
  notes: z.array(z.string()),
  nextActions: z.array(nextActionSchema),
});

export const compositionInspectionSchema = inspectionSchema.omit({ screenshotDataUrl: true }).extend({
  hasScreenshot: z.boolean(),
});

export type SensitiveField = z.infer<typeof sensitiveFieldSchema>;
export type Inspection = z.infer<typeof inspectionSchema>;
export type InspectionStatus = z.infer<typeof inspectionStatusSchema>;
export type NextAction = z.infer<typeof nextActionSchema>;
export type CompositionInspection = z.infer<typeof compositionInspectionSchema>;

export type ApiErrorBody = {
  error: {
    code: string;
    message: string;
  };
};

export function validateInspectionUrl(value: string): string {
  const trimmed = value.trim();
  if (!trimmed) throw new Error("Enter a URL to inspect.");
  if (trimmed.length > 2048) throw new Error("URLs must be 2,048 characters or fewer.");
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("Enter a complete URL, including https:// or http://.");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Only HTTP and HTTPS URLs can be inspected.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Remove embedded usernames or passwords from the URL.");
  }
  return trimmed;
}

export function toCompositionInput(inspection: Inspection): CompositionInspection {
  const { screenshotDataUrl: _screenshotDataUrl, ...input } = inspection;
  return { ...input, hasScreenshot: Boolean(inspection.screenshotDataUrl) };
}

export function usableScreenshot(inspection: Inspection): string | null {
  const value = inspection.screenshotDataUrl;
  return value && /^data:image\/(?:png|jpeg);base64,[a-z0-9+/=\s]+$/i.test(value)
    ? value
    : null;
}

export const statusLabels: Record<InspectionStatus, string> = {
  evidence_captured: "Evidence captured",
  partial_evidence: "Partial evidence",
  unavailable: "Inspection unavailable",
};

export const categoryLabels = {
  password: "Password",
  otp: "OTP / verification code",
  payment: "Payment or banking",
} as const;

export function inspectionHeadline(inspection: Inspection): string {
  if (inspection.status === "unavailable") return "Inspection unavailable.";
  if (inspection.status === "partial_evidence") return "Some evidence is missing.";
  return inspection.fields.length > 0 ? "This page asks for sensitive details." : "The capture is ready to review.";
}

export function formatObservationTime(value: string | null): string {
  if (!value) return "Observation time not reported";
  return `${new Intl.DateTimeFormat("en-IN", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" }).format(new Date(value))} UTC`;
}

export function humanizeUnavailableReason(reason: string): string {
  const known: Record<string, string> = {
    controlled_demo_capture_unavailable: "Capture unavailable in this controlled demonstration",
    blocked: "The inspection was blocked",
    timeout: "The inspection timed out",
    bot_check: "A bot check prevented inspection",
    cached: "Only a cached response was available",
    empty: "The page returned an empty response",
    unparseable: "The returned page could not be parsed",
    provider_error: "The inspection provider returned an error",
  };
  return known[reason] ?? reason.replace(/_/g, " ").replace(/^./, (letter) => letter.toUpperCase());
}

export function humanizeMissingComponent(component: string): string {
  const known: Record<string, string> = {
    location: "location evidence",
    screenshot: "screenshot",
    form_extraction: "form extraction",
    location_agreement: "location agreement",
    location_pre: "pre-capture location",
    location_post: "post-capture location",
  };
  return known[component] ?? component.replace(/_/g, " ");
}

export function safeOfficialResourceUrl(value: string | null): string | null {
  if (!value) return null;
  if (/^tel:(?:\+91)?1930$/.test(value)) return value;
  try {
    const resource = new URL(value);
    return resource.protocol === "https:" ? resource.href : null;
  } catch {
    return null;
  }
}

export function expandedNextActions(inspection: Inspection): NextAction[] {
  return inspection.nextActions.flatMap((action) => {
    if (action.id !== "open_official_resource" || !action.label.includes("https://sancharsaathi.gov.in/sfc/")) return [action];
    const actions: NextAction[] = [{ ...action, label: "Cybercrime portal" }];
    actions.push({ id: "open_official_resource", label: "Chakshu (30 days)", url: "https://sancharsaathi.gov.in/sfc/" });
    if (action.label.includes("call 1930")) actions.push({ id: "open_official_resource", label: "Call 1930 · bank", url: "tel:1930" });
    return actions;
  });
}

export function buildInspectionSummary(inspection: Inspection): string {
  const lines = [
    "Before You Tap — inspection evidence summary",
    `Inspection ID: ${inspection.id}`,
    `Requested URL: ${inspection.requestedUrl}`,
    `Status: ${statusLabels[inspection.status]}`,
    `Source: ${inspection.isControlledDemo ? "Controlled demonstration; not live provider evidence" : "Inspection service response"}`,
    `Observed at: ${inspection.observedAt ?? "Not reported"}`,
    `Screenshot: ${usableScreenshot(inspection) ? "Included in the application" : "Not available"}`,
    `Sensitive form observations: ${inspection.status === "unavailable" ? "Not performed" : inspection.fields.length}`,
  ];
  for (const field of inspection.fields) {
    if (inspection.status === "unavailable") break;
    lines.push(`- ${categoryLabels[field.category]}: ${field.rule}; form action: ${field.formAction ?? "Not reported"}`);
  }
  lines.push(
    `Location: ${inspection.location ? `${inspection.location.label}; country: ${inspection.location.normalizedCountry ?? "not reported"}; adequate: ${inspection.location.adequate ? "yes" : "no"}` : "Unavailable"}`,
    `Missing components: ${inspection.missingComponents.length ? inspection.missingComponents.join(", ") : "None reported"}`,
    `Unavailable reason: ${inspection.unavailableReason ?? "Not applicable"}`,
    "These observations describe the returned capture only. They are not a safety, authenticity, or fraud verdict.",
    "Geo-cloaking / anti-cloaking: not demonstrated.",
  );
  if (inspection.notes.length) lines.push(`Notes: ${inspection.notes.join(" | ")}`);
  return lines.join("\n");
}
