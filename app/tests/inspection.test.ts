import { describe, expect, it } from "vitest";
import {
  buildInspectionSummary,
  expandedNextActions,
  inspectionSchema,
  toCompositionInput,
  usableScreenshot,
  validateInspectionUrl,
} from "../shared/inspection";
import { makeInspection, screenshot } from "./fixtures";

 describe("inspection contract", () => {
  it("accepts the stable schema version 1 response", () => {
    expect(inspectionSchema.parse(makeInspection())).toEqual(makeInspection());
  });

  it("rejects missing and additional response keys", () => {
    const missing = makeInspection() as Record<string, unknown>;
    delete missing.location;
    expect(inspectionSchema.safeParse(missing).success).toBe(false);
    expect(inspectionSchema.safeParse({ ...makeInspection(), verdict: "anything" }).success).toBe(false);
  });

  it("rejects malformed nested field and action data", () => {
    const malformedField: unknown = { ...makeInspection(), fields: [{ category: "password", rule: "x", form_action: null }] };
    const malformedAction: unknown = { ...makeInspection(), nextActions: [{ id: "open_suspect", label: "Open", url: "https://example.com" }] };
    expect(inspectionSchema.safeParse(malformedField).success).toBe(false);
    expect(inspectionSchema.safeParse(malformedAction).success).toBe(false);
  });

  it("removes screenshot data before model composition", () => {
    const input = toCompositionInput(makeInspection());
    expect(input).not.toHaveProperty("screenshotDataUrl");
    expect(input.fields).toHaveLength(3);
  });
});

describe("URL and image boundaries", () => {
  it("splits the documented compound official resources into safe actions", () => {
    const inspection = makeInspection({ nextActions: [
      { id: "open_official_resource", label: "Open India cybercrime reporting portal | Chakshu suspected-fraud reporting (within 30 days): https://sancharsaathi.gov.in/sfc/ | If money was lost, call 1930 and contact your bank", url: "https://cybercrime.gov.in/" },
    ] });
    expect(expandedNextActions(inspection).map((action) => action.url)).toEqual([
      "https://cybercrime.gov.in/",
      "https://sancharsaathi.gov.in/sfc/",
      "tel:1930",
    ]);
  });

  it("accepts only complete HTTP(S) URLs without embedded credentials", () => {
    expect(validateInspectionUrl(" https://example.com/login ")).toBe("https://example.com/login");
    expect(() => validateInspectionUrl("javascript:alert(1)")).toThrow("Only HTTP and HTTPS");
    expect(() => validateInspectionUrl("example.com")).toThrow("complete URL");
    expect(() => validateInspectionUrl("https://user:password@example.com")).toThrow("Remove embedded");
  });

  it("only exposes PNG or JPEG base64 images", () => {
    expect(usableScreenshot(makeInspection())).toBe(screenshot);
    expect(usableScreenshot(makeInspection({ screenshotDataUrl: "data:image/svg+xml,<svg/>" }))).toBeNull();
    expect(usableScreenshot(makeInspection({ screenshotDataUrl: "https://evil.example/image" }))).toBeNull();
  });
});

describe("deterministic summary", () => {
  it("labels demonstrations and never adds a verdict", () => {
    const summary = buildInspectionSummary(makeInspection({ isControlledDemo: true }));
    expect(summary).toContain("Controlled demonstration; not live provider evidence");
    expect(summary).toContain("not a safety, authenticity, or fraud verdict");
    expect(summary).toContain("sampled exit—not same-session confirmation");
    expect(summary).toContain("Geo-cloaking / anti-cloaking: not demonstrated.");
    expect(summary).not.toContain("data:image");
  });

  it("never carries form findings into an unavailable summary", () => {
    const summary = buildInspectionSummary(makeInspection({ status: "unavailable", unavailableReason: "blocked", fields: [] }));
    expect(summary).toContain("Sensitive form observations: Not performed");
    expect(summary).toContain("Unavailable reason: blocked");
    expect(summary).toContain("Screenshot: Included");
  });
});
