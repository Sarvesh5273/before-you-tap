import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { createParser, Renderer } from "@openuidev/react-lang";
import {
  DeterministicWorkspace,
  InspectionProvider,
  investigationLibrary,
} from "../src/openui/library";
import { makeInspection, openUIProgram } from "./fixtures";

function renderWorkspace(inspection = makeInspection(), program = openUIProgram()) {
  return renderToStaticMarkup(
    <InspectionProvider value={{ inspection, onAction: vi.fn(), onOpenCapture: vi.fn() }}>
      <Renderer response={program} library={investigationLibrary} isStreaming={false} />
    </InspectionProvider>,
  );
}

describe("state-specific typed OpenUI composition", () => {
  it("parses captured evidence with early actions and deterministic limitations", () => {
    const parser = createParser(investigationLibrary.toJSONSchema(), investigationLibrary.root);
    const result = parser.parse(openUIProgram());
    expect(result.root).not.toBeNull();
    expect(result.meta.errors).toEqual([]);
    const html = renderWorkspace();
    expect(html).toContain("<h1");
    expect(html).toContain("This page asks for sensitive details.");
    expect(html).toContain("generated-workspace--visual_first");
    expect(html).toContain("type=password");
    expect(html).toContain("sampled exit—not same-session confirmation");
    expect(html).toContain("Geo-cloaking / anti-cloaking: not demonstrated.");
    expect(html.indexOf("action-bar")).toBeLessThan(html.indexOf("capture-frame"));
  });

  it("uses a distinct field-first narrative and deterministic capture headline when no fields match", () => {
    const inspection = makeInspection({ fields: [] });
    const html = renderWorkspace(inspection, openUIProgram(inspection.id, "evidence_captured", "field_first"));
    expect(html).toContain("generated-workspace--field_first");
    expect(html).toContain("The capture is ready to review.");
    expect(html.indexOf("field-observations")).toBeLessThan(html.indexOf("capture-frame"));
  });

  it("promotes partial gaps before actions and retained DOM evidence", () => {
    const inspection = makeInspection({
      status: "partial_evidence",
      screenshotDataUrl: null,
      missingComponents: ["screenshot", "location_agreement"],
      location: { level: "unconfirmed", adequate: false, label: "Location could not be confirmed", normalizedCountry: null },
    });
    const html = renderWorkspace(inspection, openUIProgram(inspection.id, "partial_evidence"));
    expect(html).toContain("Evidence needs attention");
    expect(html).toContain("screenshot, location agreement");
    expect(html.indexOf("evidence-gaps")).toBeLessThan(html.indexOf("action-bar"));
    expect(html.indexOf("action-bar")).toBeLessThan(html.indexOf("field-observations"));
    expect(html).not.toContain("capture-frame");
    expect(html).toContain("Location unconfirmed");
  });

  it("refuses to render a section generated for another inspection", () => {
    const html = renderWorkspace(makeInspection(), openUIProgram("another_id"));
    expect(html).toContain("does not belong to the current inspection");
    expect(html).not.toContain("type=password");
  });
});

describe("concise deterministic evidence views", () => {
  it("labels a controlled demonstration and formats observation time", () => {
    const html = renderWorkspace(makeInspection({ isControlledDemo: true }));
    expect(html).toContain("Controlled demonstration — not live provider evidence.");
    expect(html).toContain("20 Dec 2026, 8:00 am UTC");
  });

  it("omits empty capture, fields, and location panels for unavailable evidence", () => {
    const inspection = makeInspection({ status: "unavailable", fields: [], screenshotDataUrl: null, unavailableReason: "controlled_demo_capture_unavailable", location: null });
    const html = renderToStaticMarkup(<DeterministicWorkspace inspection={inspection} onAction={vi.fn()} onOpenCapture={vi.fn()} />);
    expect(html).toContain("Capture unavailable in this controlled demonstration");
    expect(html).toContain("Form extraction not performed");
    expect(html).not.toContain("capture-frame");
    expect(html).not.toContain("field-observations");
    expect(html).not.toContain("location-evidence");
    expect(html).toContain("record-details");
  });

  it("offers a primary share action and one focused reporting entry point", () => {
    const html = renderWorkspace(makeInspection({ nextActions: [
      { id: "open_official_resource", label: "Cybercrime", url: "https://cybercrime.gov.in/report" },
      { id: "open_official_resource", label: "Call 1930", url: "tel:1930" },
    ] }));
    expect(html).toContain("Share inspection brief");
    expect(html).toContain("Reporting options");
    expect(html).not.toContain("disabled");
    expect(html).not.toContain('href="https://cybercrime.gov.in/report"');
  });

  it("rejects unsupported resource schemes as usable actions", () => {
    const html = renderWorkspace(makeInspection({ nextActions: [{ id: "open_official_resource", label: "Open resource", url: "javascript:alert(1)" }] }));
    expect(html).toContain("disabled");
    expect(html).toContain("No official reporting options were supplied");
    expect(html).not.toContain('href="javascript:alert(1)"');
  });
});
