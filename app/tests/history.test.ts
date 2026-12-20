import { describe, expect, it } from "vitest";
import { InspectionBundleCache } from "../server/history";
import { makeInspection, openUIProgram } from "./fixtures";

describe("bounded read-only inspection cache", () => {
  it("expires saved evidence and does not recreate it", () => {
    let now = 100;
    const cache = new InspectionBundleCache(2, 50, () => now);
    cache.put(makeInspection(), null);
    now = 149;
    expect(cache.get("case_01JABC")?.inspection.id).toBe("case_01JABC");
    now = 150;
    expect(cache.get("case_01JABC")).toBeNull();
  });

  it("evicts the least recently inserted bundle beyond the bound", () => {
    const cache = new InspectionBundleCache(2);
    cache.put(makeInspection({ id: "first" }), null);
    cache.put(makeInspection({ id: "second" }), null);
    cache.put(makeInspection({ id: "third" }), null);
    expect(cache.get("first")).toBeNull();
    expect(cache.get("second")).not.toBeNull();
    expect(cache.get("third")).not.toBeNull();
  });

  it("retains validated final composition alongside the original inspection", () => {
    const cache = new InspectionBundleCache(2, 50, () => 1000);
    const inspection = makeInspection();
    const composition = { response: openUIProgram(), model: "mock-model" };
    cache.put(inspection, composition);
    expect(cache.get(inspection.id)).toEqual({ inspection, composition, savedAt: 1000 });
  });
});
