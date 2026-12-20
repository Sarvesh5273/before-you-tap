import { describe, expect, it, vi } from "vitest";
import { shareInspectionBrief } from "../src/lib/share";
import { makeInspection } from "./fixtures";

describe("inspection brief sharing", () => {
  it("acknowledges native share only after it succeeds", async () => {
    const share = vi.fn().mockResolvedValue(undefined);
    const writeText = vi.fn();
    await expect(shareInspectionBrief(makeInspection(), { secure: true, share, clipboard: { writeText } })).resolves.toMatchObject({ outcome: "shared" });
    expect(share).toHaveBeenCalledOnce();
    expect(writeText).not.toHaveBeenCalled();
  });

  it("falls back to clipboard after a native-share failure and includes limitations", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    const result = await shareInspectionBrief(makeInspection({ isControlledDemo: true }), {
      secure: true,
      share: vi.fn().mockRejectedValue(new Error("unavailable")),
      clipboard: { writeText },
    });
    expect(result.outcome).toBe("copied");
    expect(writeText.mock.calls[0][0]).toContain("Controlled demonstration; not live provider evidence");
    expect(writeText.mock.calls[0][0]).toContain("Geo-cloaking / anti-cloaking: not demonstrated.");
  });

  it("does not copy after a user cancels native sharing", async () => {
    const writeText = vi.fn();
    const result = await shareInspectionBrief(makeInspection(), {
      secure: true,
      share: vi.fn().mockRejectedValue(new DOMException("cancelled", "AbortError")),
      clipboard: { writeText },
    });
    expect(result.outcome).toBe("dismissed");
    expect(writeText).not.toHaveBeenCalled();
  });

  it("reports clipboard failure honestly when native share is absent", async () => {
    const result = await shareInspectionBrief(makeInspection(), { secure: true, clipboard: { writeText: vi.fn().mockRejectedValue(new Error("denied")) } });
    expect(result).toMatchObject({ outcome: "failed" });
  });
});
