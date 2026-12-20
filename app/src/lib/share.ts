import { buildInspectionSummary, type Inspection } from "../../shared/inspection";

export type SharePlatform = {
  secure: boolean;
  share?: (data: ShareData) => Promise<void>;
  clipboard?: { writeText: (text: string) => Promise<void> };
};

export type ShareResult = {
  outcome: "shared" | "copied" | "dismissed" | "failed";
  message: string;
};

function isCancellation(error: unknown): boolean {
  return error instanceof Error && error.name === "AbortError";
}

async function copyBrief(text: string, platform: SharePlatform): Promise<boolean> {
  if (!platform.secure || !platform.clipboard) return false;
  try {
    await platform.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

export async function shareInspectionBrief(inspection: Inspection, platform: SharePlatform): Promise<ShareResult> {
  const text = buildInspectionSummary(inspection);
  if (platform.share) {
    try {
      await platform.share({ title: "Before You Tap — inspection brief", text });
      return { outcome: "shared", message: "Inspection brief shared." };
    } catch (error) {
      if (isCancellation(error)) return { outcome: "dismissed", message: "Sharing dismissed. Nothing was copied." };
      if (await copyBrief(text, platform)) return { outcome: "copied", message: "Native sharing failed. The inspection brief was copied instead." };
      return { outcome: "failed", message: "Native sharing failed and the clipboard was unavailable." };
    }
  }
  if (await copyBrief(text, platform)) return { outcome: "copied", message: "Native sharing is unavailable here. The inspection brief was copied." };
  return { outcome: "failed", message: "Sharing and clipboard access are unavailable in this browser." };
}
