import type { Inspection } from "../shared/inspection.js";

export type SavedComposition = { response: string; model: string };
export type SavedInspectionBundle = {
  inspection: Inspection;
  composition: SavedComposition | null;
  savedAt: number;
};

type CacheEntry = { bundle: SavedInspectionBundle; expiresAt: number };

export class InspectionBundleCache {
  private readonly entries = new Map<string, CacheEntry>();

  constructor(private readonly maxEntries = 50, private readonly ttlMs = 30 * 60_000, private readonly now: () => number = Date.now) {
    if (!Number.isInteger(maxEntries) || maxEntries < 1 || !Number.isFinite(ttlMs) || ttlMs <= 0) throw new Error("Invalid inspection cache bounds");
  }

  put(inspection: Inspection, composition: SavedComposition | null): SavedInspectionBundle {
    const id = inspection.id;
    this.entries.delete(id);
    const bundle = { inspection, composition, savedAt: this.now() };
    this.entries.set(id, { bundle, expiresAt: bundle.savedAt + this.ttlMs });
    while (this.entries.size > this.maxEntries) {
      const oldest = this.entries.keys().next().value;
      if (oldest) this.entries.delete(oldest);
    }
    return bundle;
  }

  get(id: string): SavedInspectionBundle | null {
    const entry = this.entries.get(id);
    if (!entry) return null;
    if (entry.expiresAt <= this.now()) {
      this.entries.delete(id);
      return null;
    }
    return entry.bundle;
  }
}
