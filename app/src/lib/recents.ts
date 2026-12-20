import { z } from "zod/v4";
import { inspectionStatusSchema, type Inspection } from "../../shared/inspection";

export const RECENTS_STORAGE_KEY = "before-you-tap:recents:v1";
export const RECENT_LIMIT = 5;

export const recentMetadataSchema = z.strictObject({
  id: z.string().min(1),
  requestedUrl: z.string().min(1),
  status: inspectionStatusSchema,
  isControlledDemo: z.boolean(),
  observedAt: z.iso.datetime({ offset: true }).nullable(),
  hasComposition: z.boolean(),
});
const recentListSchema = z.array(recentMetadataSchema).max(RECENT_LIMIT);

export type RecentMetadata = z.infer<typeof recentMetadataSchema>;
type RecentStorage = Pick<Storage, "getItem" | "setItem">;

export function readRecents(storage?: RecentStorage): RecentMetadata[] {
  if (!storage) return [];
  try {
    const raw = storage.getItem(RECENTS_STORAGE_KEY);
    if (!raw) return [];
    const result = recentListSchema.safeParse(JSON.parse(raw));
    return result.success ? result.data : [];
  } catch {
    return [];
  }
}

export function putRecent(inspection: Inspection, hasComposition: boolean, storage?: RecentStorage): RecentMetadata[] {
  const current = readRecents(storage);
  const next: RecentMetadata = {
    id: inspection.id,
    requestedUrl: inspection.requestedUrl,
    status: inspection.status,
    isControlledDemo: inspection.isControlledDemo,
    observedAt: inspection.observedAt,
    hasComposition: current.find((item) => item.id === inspection.id)?.hasComposition || hasComposition,
  };
  const updated = [next, ...current.filter((item) => item.id !== inspection.id)].slice(0, RECENT_LIMIT);
  if (storage) {
    try { storage.setItem(RECENTS_STORAGE_KEY, JSON.stringify(updated)); } catch { /* Storage can be denied without blocking inspection. */ }
  }
  return updated;
}
