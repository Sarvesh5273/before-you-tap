import { describe, expect, it } from "vitest";
import { putRecent, readRecents, RECENTS_STORAGE_KEY, RECENT_LIMIT } from "../src/lib/recents";
import { makeInspection } from "./fixtures";

function memoryStorage() {
  const values = new Map<string, string>();
  return {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => { values.set(key, value); },
    values,
  };
}

describe("session recents metadata", () => {
  it("caps at five and keeps newest first without screenshot or field data", () => {
    const storage = memoryStorage();
    for (let index = 0; index < 7; index += 1) {
      putRecent(makeInspection({ id: `inspection_${index}` }), index % 2 === 0, storage);
    }
    const recent = readRecents(storage);
    expect(recent).toHaveLength(RECENT_LIMIT);
    expect(recent.map((item) => item.id)).toEqual(["inspection_6", "inspection_5", "inspection_4", "inspection_3", "inspection_2"]);
    expect(JSON.stringify(recent)).not.toContain("screenshotDataUrl");
    expect(JSON.stringify(recent)).not.toContain("fields");
  });

  it("moves a restored inspection to the front without downgrading composition state", () => {
    const storage = memoryStorage();
    putRecent(makeInspection(), true, storage);
    putRecent(makeInspection(), false, storage);
    const recent = readRecents(storage);
    expect(recent).toHaveLength(1);
    expect(recent[0].hasComposition).toBe(true);
  });

  it("ignores invalid or inaccessible stored history", () => {
    expect(readRecents()).toEqual([]);
    expect(readRecents({ getItem: () => "{invalid", setItem: () => undefined })).toEqual([]);
  });

  it("stores only the explicit metadata contract", () => {
    const storage = memoryStorage();
    putRecent(makeInspection(), true, storage);
    expect(Object.keys(JSON.parse(storage.values.get(RECENTS_STORAGE_KEY)!)[0]).sort()).toEqual([
      "hasComposition", "id", "isControlledDemo", "observedAt", "requestedUrl", "status",
    ]);
  });
});
