import { once } from "node:events";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createParser } from "@openuidev/react-lang";
import { createApplication } from "../server/app";
import { investigationLibrary } from "../src/openui/library";
import { toCompositionInput } from "../shared/inspection";
import { makeInspection, openUIProgram } from "./fixtures";

const servers: Server[] = [];

async function withApp(options: Parameters<typeof createApplication>[0], run: (baseUrl: string) => Promise<void>) {
  const server = createApplication(options).listen(0, "127.0.0.1");
  servers.push(server);
  await once(server, "listening");
  const { port } = server.address() as AddressInfo;
  await run(`http://127.0.0.1:${port}`);
}

afterEach(async () => {
  vi.unstubAllGlobals();
  await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))));
});

function gatewayResponse(content = openUIProgram(), status = 200) {
  if (status !== 200) return new Response(JSON.stringify({ error: "gateway error" }), { status });
  const chunks = content.split(/(?<=\n)/).map((text, index) => `data: ${JSON.stringify({
    id: "chatcmpl_local_test",
    object: "chat.completion.chunk",
    created: 0,
    model: "google/gemini-4-neon-free",
    choices: [{ index: 0, delta: { content: text }, finish_reason: null }],
  })}\n\n`).join("");
  return new Response(`${chunks}data: [DONE]\n\n`, { status, headers: { "Content-Type": "text/event-stream" } });
}

function events(body: string) {
  return body.trim().split(/\r?\n\r?\n/).map((block) => {
    const event = /(?:^|\n)event: ([^\n]+)/.exec(block)?.[1];
    const data = /(?:^|\n)data: ([^\n]+)/.exec(block)?.[1];
    return { event, data: data ? JSON.parse(data) : null };
  });
}

const composeRequest = (baseUrl: string, fetchImpl: typeof fetch = fetch) => fetchImpl(`${baseUrl}/api/compose`, {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ inspection: toCompositionInput(makeInspection()) }),
});

describe("inspection proxy", () => {
  it("posts only the validated URL to the independent Python service", async () => {
    const evidence = makeInspection();
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify(evidence), { status: 200 }));
    await withApp({ fetchImpl: fetchMock, apiKey: "" }, async (baseUrl) => {
      const response = await fetch(`${baseUrl}/api/inspect`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: ` ${evidence.requestedUrl} ` }) });
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual(evidence);
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith("http://localhost:8787/api/inspect", expect.objectContaining({ method: "POST", body: JSON.stringify({ url: evidence.requestedUrl }), redirect: "error" }));
  });

  it("returns explicit upstream HTTP errors without a fallback success", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response("blocked", { status: 403 }));
    await withApp({ fetchImpl: fetchMock, apiKey: "" }, async (baseUrl) => {
      const response = await fetch(`${baseUrl}/api/inspect`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: "https://example.com" }) });
      expect(response.status).toBe(403);
      expect(await response.json()).toMatchObject({ error: { code: "INSPECTION_HTTP_ERROR" } });
    });
  });

  it("rejects invalid JSON and malformed success shapes", async () => {
    for (const upstream of [new Response("not-json", { status: 200 }), new Response(JSON.stringify({ status: "evidence_captured" }), { status: 200 })]) {
      const fetchMock = vi.fn().mockResolvedValue(upstream);
      await withApp({ fetchImpl: fetchMock, apiKey: "" }, async (baseUrl) => {
        const response = await fetch(`${baseUrl}/api/inspect`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: "https://example.com" }) });
        expect(response.status).toBe(502);
        expect((await response.json()).error.code).toMatch(/^INSPECTION_INVALID/);
      });
    }
  });

  it("enforces the inspection deadline without fabricating a result", async () => {
    const fetchMock = vi.fn().mockImplementation((_url, init) => new Promise<Response>((_resolve, reject) => {
      init.signal.addEventListener("abort", () => reject(init.signal.reason), { once: true });
    }));
    await withApp({ fetchImpl: fetchMock, apiKey: "", inspectionTimeoutMs: 5 }, async (baseUrl) => {
      const response = await fetch(`${baseUrl}/api/inspect`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: "https://example.com" }) });
      expect(response.status).toBe(504);
      expect(await response.json()).toMatchObject({ error: { code: "INSPECTION_TIMEOUT" } });
    });
  });

  it("reads cached evidence without another provider call and reports a cache miss", async () => {
    const evidence = makeInspection();
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify(evidence), { status: 200 }));
    await withApp({ fetchImpl: fetchMock, apiKey: "" }, async (baseUrl) => {
      await fetch(`${baseUrl}/api/inspect`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: evidence.requestedUrl }) });
      const saved = await fetch(`${baseUrl}/api/inspections/${encodeURIComponent(evidence.id)}`);
      expect(saved.status).toBe(200);
      expect((await saved.json()).inspection).toEqual(evidence);
      const missing = await fetch(`${baseUrl}/api/inspections/expired`);
      expect(missing.status).toBe(404);
      expect((await missing.json()).error.code).toBe("INSPECTION_NOT_CACHED");
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("rejects unsupported input before any service call", async () => {
    const fetchMock = vi.fn();
    await withApp({ fetchImpl: fetchMock, apiKey: "" }, async (baseUrl) => {
      const response = await fetch(`${baseUrl}/api/inspect`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: "file:///etc/passwd" }) });
      expect(response.status).toBe(400);
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("streamed OpenUI Gateway integration", () => {
  it("reports the supported default selection without making a model request", async () => {
    const fetchMock = vi.fn();
    await withApp({ fetchImpl: fetchMock, apiKey: "" }, async (baseUrl) => {
      const response = await fetch(`${baseUrl}/api/diagnostics/openui`);
      expect(response.status).toBe(200);
      expect(await response.json()).toMatchObject({
        configuredModel: "openai/gpt-6.2-sol",
        selectedModel: "google/gemini-4-neon-free",
        usingSupportedDefault: true,
        openUIConfigured: false,
      });
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("fails closed with no key and performs no model request", async () => {
    const fetchMock = vi.fn();
    await withApp({ fetchImpl: fetchMock, apiKey: "" }, async (baseUrl) => {
      const response = await composeRequest(baseUrl);
      expect(response.status).toBe(503);
      expect(await response.json()).toMatchObject({ error: { code: "OPENUI_NOT_CONFIGURED" } });
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("streams deltas, attaches one persisted Query, and keeps screenshots out of the model", async () => {
    const clientFetch = globalThis.fetch;
    const fetchMock = vi.fn().mockResolvedValue(gatewayResponse());
    vi.stubGlobal("fetch", fetchMock);
    await withApp({ fetchImpl: fetchMock, apiKey: "local-test-key" }, async (baseUrl) => {
      const response = await clientFetch(`${baseUrl}/api/compose`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ inspection: toCompositionInput(makeInspection()) }) });
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")).toContain("text/event-stream");
      const streamed = events(await response.text());
      expect(streamed.filter((item) => item.event === "delta").length).toBeGreaterThan(2);
      const done = streamed.find((item) => item.event === "done")?.data;
      expect(done.model).toBe("google/gemini-4-neon-free");
      expect(done.response).toContain("record = PersistedInspection(persisted.id)");
      expect(done.response).toContain('persisted = Query("get_persisted_inspection", {"id": "case_01JABC"}, null)');
      expect(done.response.match(/Query\(/g)).toHaveLength(1);
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [endpoint, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(endpoint).toBe("https://api.thesys.dev/v1/chat/completions");
    const payload = JSON.parse(String(init.body));
    expect(payload.stream).toBe(true);
    expect(payload.messages[0].content).toContain("openui:config");
    expect(payload.messages[1].content).not.toContain("data:image");
    expect(payload.messages[1].content).toContain('"hasScreenshot":true');
  });

  it("keeps the persisted record inside a live OpenUI stored-message content frame", async () => {
    const clientFetch = globalThis.fetch;
    const fetchMock = vi.fn().mockResolvedValue(gatewayResponse(`]]>openui:content?thesys=true\n\`\`\`openui-lang\n${openUIProgram()}\n\`\`\`\n]]>openui:end`));
    vi.stubGlobal("fetch", fetchMock);
    await withApp({ fetchImpl: fetchMock, apiKey: "local-test-key" }, async (baseUrl) => {
      const response = await composeRequest(baseUrl, clientFetch);
      const done = events(await response.text()).find((item) => item.event === "done")?.data;
      expect(done.response.indexOf("record = PersistedInspection")).toBeLessThan(done.response.indexOf("]]>openui:end"));
      const parsed = createParser(investigationLibrary.toJSONSchema(), investigationLibrary.root).parse(done.response);
      const sections = parsed.root?.props.sections;
      expect(Array.isArray(sections) && sections.some((section) => section?.typeName === "PersistedInspection")).toBe(true);
      expect(parsed.meta.errors).toEqual([]);
      expect(parsed.meta.unresolved).not.toContain("record");
      expect(parsed.queryStatements).toHaveLength(1);
    });
  });

  it("retrieves the validated saved composition without new inspection or model calls", async () => {
    const clientFetch = globalThis.fetch;
    const fetchMock = vi.fn().mockImplementation((url) => Promise.resolve(String(url).includes("localhost:8787")
      ? new Response(JSON.stringify(makeInspection()), { status: 200 })
      : gatewayResponse()));
    vi.stubGlobal("fetch", fetchMock);
    await withApp({ fetchImpl: fetchMock, apiKey: "local-test-key" }, async (baseUrl) => {
      await clientFetch(`${baseUrl}/api/inspect`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: makeInspection().requestedUrl }) });
      const streamed = await composeRequest(baseUrl, clientFetch);
      expect(streamed.status).toBe(200);
      await streamed.text();
      const saved = await clientFetch(`${baseUrl}/api/inspections/case_01JABC`);
      expect(saved.status).toBe(200);
      const bundle = await saved.json();
      expect(bundle.composition.model).toBe("google/gemini-4-neon-free");
      expect(bundle.composition.response).toContain("PersistedInspection(persisted.id)");
      expect(bundle.inspection.screenshotDataUrl).toBe(makeInspection().screenshotDataUrl);
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  for (const [name, generation] of [
    ["malformed model output", "This page is fine."],
    ["an omitted required action", openUIProgram().replace(", actions,", ",").split("\n").filter((line) => !line.startsWith("actions =")).join("\n")],
    ["a different inspection ID", openUIProgram("different_inspection")],
    ["a misleading narrative variant", openUIProgram("case_01JABC", "evidence_captured", "recovery_first")],
    ["an unavailable result with forbidden empty panels", `${openUIProgram("case_01JABC", "unavailable").replace("overview, actions", "overview, actions, capture, fields, location")}\ncapture = CaptureFrame("case_01JABC")\nfields = FieldObservations("case_01JABC")\nlocation = LocationEvidence("case_01JABC")`],
  ]) {
    it(`rejects ${name} through the stream error channel`, async () => {
      const clientFetch = globalThis.fetch;
      const fetchMock = vi.fn().mockResolvedValue(gatewayResponse(generation));
      vi.stubGlobal("fetch", fetchMock);
      await withApp({ fetchImpl: fetchMock, apiKey: "local-test-key" }, async (baseUrl) => {
        const response = await clientFetch(`${baseUrl}/api/compose`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ inspection: toCompositionInput(makeInspection({ status: name.includes("unavailable") ? "unavailable" : "evidence_captured", location: name.includes("unavailable") ? null : makeInspection().location })) }) });
        expect(response.status).toBe(200);
        const error = events(await response.text()).find((item) => item.event === "error")?.data;
        expect(error.error.code).toBe("OPENUI_INVALID_COMPOSITION");
      });
    });
  }

  it("enforces the composition deadline and preserves deterministic evidence", async () => {
    const clientFetch = globalThis.fetch;
    const fetchMock = vi.fn().mockImplementation((_url, init) => new Promise<Response>((_resolve, reject) => {
      init.signal.addEventListener("abort", () => reject(init.signal.reason), { once: true });
    }));
    vi.stubGlobal("fetch", fetchMock);
    await withApp({ fetchImpl: fetchMock, apiKey: "local-test-key", modelTimeoutMs: 5 }, async (baseUrl) => {
      const response = await composeRequest(baseUrl, clientFetch);
      expect(response.status).toBe(504);
      expect(await response.json()).toMatchObject({ error: { code: "OPENUI_TIMEOUT" } });
    });
  });

  it("surfaces explicit Gateway HTTP errors", async () => {
    const clientFetch = globalThis.fetch;
    const fetchMock = vi.fn().mockResolvedValue(gatewayResponse("", 401));
    vi.stubGlobal("fetch", fetchMock);
    await withApp({ fetchImpl: fetchMock, apiKey: "local-test-key" }, async (baseUrl) => {
      const response = await composeRequest(baseUrl, clientFetch);
      expect(response.status).toBe(401);
      expect(await response.json()).toMatchObject({ error: { code: "OPENUI_GATEWAY_ERROR" } });
    });
  });
});
