import { afterEach, describe, expect, it, vi } from "vitest";
import { composeWorkspace, inspectUrl, RequestError } from "../src/lib/api";
import { toCompositionInput } from "../shared/inspection";
import { makeInspection } from "./fixtures";

 afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("browser inspection client", () => {
  it("accepts only the validated inspection payload", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify(makeInspection()), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    await expect(inspectUrl(" https://suspicious.example/login ")).resolves.toEqual(makeInspection());
    expect(fetchMock).toHaveBeenCalledWith("/api/inspect", expect.objectContaining({ method: "POST", body: JSON.stringify({ url: "https://suspicious.example/login" }) }));
  });

  it("surfaces explicit HTTP errors", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: { code: "INSPECTION_HTTP_ERROR", message: "Service returned HTTP 503" } }), { status: 503 })));
    await expect(inspectUrl("https://example.com")).rejects.toMatchObject({ code: "INSPECTION_HTTP_ERROR", status: 503, message: "Service returned HTTP 503" });
  });

  it("rejects non-JSON success responses", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("not json", { status: 200 })));
    await expect(inspectUrl("https://example.com")).rejects.toMatchObject({ code: "INVALID_JSON" });
  });

  it("rejects malformed success payloads instead of showing evidence", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ status: "evidence_captured" }), { status: 200 })));
    await expect(inspectUrl("https://example.com")).rejects.toMatchObject({ code: "INVALID_INSPECTION" });
  });

  it("reads cumulative SSE deltas and the persisted final program", async () => {
    const encoder = new TextEncoder();
    const finalProgram = "root = Investigation(\"case_01JABC\", [overview, actions])\nrecord = PersistedInspection(persisted.id)\npersisted = Query(\"get_persisted_inspection\")";
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(new ReadableStream({
      start(controller) {
        controller.enqueue(encoder.encode('event: delta\ndata: {"text":"root = Investigation"}\n\n'));
        controller.enqueue(encoder.encode('event: delta\ndata: {"text":"..."}\n\nevent: done\ndata: '));
        controller.enqueue(encoder.encode(`${JSON.stringify({ response: finalProgram, model: "stream-test" })}\n\n`));
        controller.close();
      },
    }), { status: 200, headers: { "Content-Type": "text/event-stream" } })));
    const deltas: string[] = [];
    const result = await composeWorkspace(toCompositionInput(makeInspection()), undefined, { onDelta: (value) => deltas.push(value) });
    expect(result).toEqual({ response: finalProgram, model: "stream-test" });
    expect(deltas).toEqual(["root = Investigation", "root = Investigation...", finalProgram]);
  });

  it("rejects malformed stream events without accepting a composition", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response('event: delta\ndata: nope\n\n', { status: 200 })));
    await expect(composeWorkspace(toCompositionInput(makeInspection()))).rejects.toMatchObject({ code: "INVALID_COMPOSITION_STREAM" });
  });

  it("enforces the composition deadline as an explicit fallback", async () => {
    vi.stubGlobal("fetch", vi.fn().mockImplementation((_url, init) => new Promise<Response>((_resolve, reject) => {
      init.signal.addEventListener("abort", () => reject(init.signal.reason), { once: true });
    })));
    await expect(composeWorkspace(toCompositionInput(makeInspection()), undefined, { timeoutMs: 5 })).rejects.toMatchObject({ code: "COMPOSITION_TIMEOUT", status: 504 });
  });

  it("enforces the overall workflow deadline during inspection", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("fetch", vi.fn().mockImplementation((_url, init) => new Promise<Response>((_resolve, reject) => {
      init.signal.addEventListener("abort", () => reject(init.signal.reason), { once: true });
    })));
    const controller = new AbortController();
    const promise = inspectUrl("https://example.com", controller.signal);
    const rejection = expect(promise).rejects.toMatchObject({ code: "WORKFLOW_TIMEOUT", status: 504 });
    controller.abort(new DOMException("Deadline", "TimeoutError"));
    await rejection;
  });

  it("reports transport failure without fabricating a result", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("offline")));
    const promise = inspectUrl("https://example.com");
    await expect(promise).rejects.toBeInstanceOf(RequestError);
    await expect(promise).rejects.toMatchObject({ code: "NETWORK_ERROR" });
  });
});
