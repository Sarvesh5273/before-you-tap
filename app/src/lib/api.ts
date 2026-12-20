import { z } from "zod/v4";
import {
  compositionInspectionSchema,
  inspectionSchema,
  validateInspectionUrl,
  type ApiErrorBody,
  type CompositionInspection,
  type Inspection,
} from "../../shared/inspection";
import {
  COMPOSITION_CLIENT_TIMEOUT_MS,
  INSPECTION_CLIENT_TIMEOUT_MS,
  WORKFLOW_TIMEOUT_MS,
} from "../../shared/timing";

export class RequestError extends Error {
  constructor(message: string, public readonly code: string, public readonly status: number) {
    super(message);
    this.name = "RequestError";
  }
}

async function errorFromResponse(response: Response, fallback: string): Promise<RequestError> {
  let body: ApiErrorBody | undefined;
  try {
    body = await response.json() as ApiErrorBody;
  } catch {
    // An upstream proxy or gateway can return a non-JSON error page.
  }
  return new RequestError(
    body?.error?.message || fallback,
    body?.error?.code || "REQUEST_FAILED",
    response.status,
  );
}

function boundedSignal(parent: AbortSignal | undefined, timeoutMs: number): AbortSignal {
  const timeout = AbortSignal.timeout(timeoutMs);
  return parent ? AbortSignal.any([parent, timeout]) : timeout;
}

function isTimeout(signal: AbortSignal): boolean {
  return typeof signal.reason === "object" && signal.reason !== null && "name" in signal.reason && signal.reason.name === "TimeoutError";
}

function isAbort(error: unknown): boolean {
  return error instanceof Error && (error.name === "AbortError" || error.name === "TimeoutError");
}

function workflowTimedOut(parent: AbortSignal | undefined): boolean {
  return Boolean(parent?.aborted && isTimeout(parent));
}

export async function inspectUrl(url: string, signal?: AbortSignal): Promise<Inspection> {
  const requestedUrl = validateInspectionUrl(url);
  const requestSignal = boundedSignal(signal, INSPECTION_CLIENT_TIMEOUT_MS);
  let response: Response;
  try {
    response = await fetch("/api/inspect", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: requestedUrl }),
      signal: requestSignal,
    });
  } catch (error) {
    if (isTimeout(requestSignal)) {
      if (workflowTimedOut(signal)) {
        throw new RequestError(`The complete workflow reached its ${WORKFLOW_TIMEOUT_MS / 1000}-second limit. No result was accepted.`, "WORKFLOW_TIMEOUT", 504);
      }
      throw new RequestError("The inspection service did not respond within 65 seconds. No evidence was returned.", "INSPECTION_TIMEOUT", 504);
    }
    if (signal?.aborted && isAbort(error)) throw error;
    throw new RequestError("The inspection service could not be reached. No evidence was returned.", "NETWORK_ERROR", 0);
  }
  if (!response.ok) {
    throw await errorFromResponse(response, `Inspection failed with HTTP ${response.status}. No evidence was returned.`);
  }
  let data: unknown;
  try {
    data = await response.json();
  } catch {
    throw new RequestError("The inspection service returned invalid JSON. No result was accepted.", "INVALID_JSON", response.status);
  }
  const parsed = inspectionSchema.safeParse(data);
  if (!parsed.success) {
    throw new RequestError("The inspection response did not match schema version 1. No result was accepted.", "INVALID_INSPECTION", response.status);
  }
  return parsed.data;
}

type ComposeOptions = {
  timeoutMs?: number;
  onDelta?: (response: string) => void;
};

export async function composeWorkspace(
  inspection: CompositionInspection,
  signal?: AbortSignal,
  options: ComposeOptions = {},
): Promise<{ response: string; model: string }> {
  compositionInspectionSchema.parse(inspection);
  const requestSignal = boundedSignal(signal, options.timeoutMs ?? COMPOSITION_CLIENT_TIMEOUT_MS);
  let response: Response;
  try {
    response = await fetch("/api/compose", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "text/event-stream" },
      body: JSON.stringify({ inspection }),
      signal: requestSignal,
    });
  } catch (error) {
    if (isTimeout(requestSignal)) {
      const message = workflowTimedOut(signal)
        ? `The complete workflow reached its ${WORKFLOW_TIMEOUT_MS / 1000}-second limit. The deterministic evidence report remains available.`
        : "OpenUI composition did not finish within 10 seconds. The deterministic evidence report remains available.";
      throw new RequestError(message, "COMPOSITION_TIMEOUT", 504);
    }
    if (signal?.aborted && isAbort(error)) throw error;
    throw new RequestError("OpenUI composition could not be reached. The deterministic evidence report is still available.", "NETWORK_ERROR", 0);
  }
  if (!response.ok) {
    throw await errorFromResponse(response, "OpenUI could not compose this workspace. The deterministic evidence report is still available.");
  }
  if (!response.body) {
    throw new RequestError("OpenUI returned no event stream. The deterministic evidence report remains available.", "INVALID_COMPOSITION_STREAM", response.status);
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let generation = "";
  let final: { response: string; model: string } | null = null;

  const consume = (block: string) => {
    if (!block.trim()) return;
    let event = "delta";
    const data: string[] = [];
    for (const line of block.split("\n")) {
      if (line.startsWith("event:")) event = line.slice(6).trim();
      if (line.startsWith("data:")) data.push(line.slice(5).trimStart());
    }
    let payload: unknown;
    try {
      payload = JSON.parse(data.join("\n"));
    } catch {
      throw new RequestError("OpenUI sent a malformed stream event. The deterministic evidence report remains available.", "INVALID_COMPOSITION_STREAM", response.status);
    }
    if (event === "error") {
      const error = (payload as ApiErrorBody | undefined)?.error;
      throw new RequestError(error?.message || "OpenUI composition failed. The deterministic evidence report remains available.", error?.code || "COMPOSITION_STREAM_ERROR", 502);
    }
    if (event === "delta") {
      const text = (payload as { text?: unknown })?.text;
      if (typeof text !== "string") throw new RequestError("OpenUI sent an invalid delta. The deterministic evidence report remains available.", "INVALID_COMPOSITION_STREAM", response.status);
      generation += text;
      options.onDelta?.(generation);
      return;
    }
    if (event === "done") {
      const candidate = payload as { response?: unknown; model?: unknown };
      if (typeof candidate?.response !== "string" || typeof candidate.model !== "string") {
        throw new RequestError("OpenUI sent an invalid completion event. The deterministic evidence report remains available.", "INVALID_COMPOSITION_STREAM", response.status);
      }
      final = { response: candidate.response, model: candidate.model };
      options.onDelta?.(candidate.response);
    }
  };

  try {
    while (!final) {
      const { done, value } = await reader.read();
      buffer += decoder.decode(value, { stream: !done });
      const normalized = buffer.replace(/\r\n/g, "\n");
      const blocks = normalized.split("\n\n");
      buffer = blocks.pop() ?? "";
      for (const block of blocks) consume(block);
      if (done) {
        if (buffer.trim()) consume(buffer.replace(/\r\n/g, "\n"));
        break;
      }
    }
  } catch (error) {
    if (error instanceof RequestError) throw error;
    if (isTimeout(requestSignal)) {
      throw new RequestError("OpenUI composition timed out while streaming. The deterministic evidence report remains available.", "COMPOSITION_TIMEOUT", 504);
    }
    if (signal?.aborted && isAbort(error)) throw error;
    throw new RequestError("OpenUI's event stream was interrupted. The deterministic evidence report remains available.", "COMPOSITION_STREAM_ERROR", 502);
  }
  if (!final) {
    throw new RequestError("OpenUI's event stream ended before completion. The deterministic evidence report remains available.", "COMPOSITION_STREAM_ERROR", 502);
  }
  return final;
}

const savedBundleSchema = z.strictObject({
  inspection: inspectionSchema,
  composition: z.strictObject({ response: z.string().min(1), model: z.string().min(1) }).nullable(),
  savedAt: z.number().int().nonnegative(),
});
export type SavedInspectionBundle = z.infer<typeof savedBundleSchema>;

export async function getSavedInspection(id: string, signal?: AbortSignal): Promise<SavedInspectionBundle> {
  let response: Response;
  try {
    response = await fetch(`/api/inspections/${encodeURIComponent(id)}`, {
      headers: { Accept: "application/json" },
      signal: boundedSignal(signal, COMPOSITION_CLIENT_TIMEOUT_MS),
    });
  } catch (error) {
    if (signal?.aborted && isAbort(error)) throw error;
    throw new RequestError("The saved inspection could not be read. No new inspection was started.", "CACHE_READ_ERROR", 0);
  }
  if (!response.ok) {
    throw await errorFromResponse(response, "This inspection is no longer cached. No new inspection or composition was started.");
  }
  let data: unknown;
  try {
    data = await response.json();
  } catch {
    throw new RequestError("The saved inspection response was unreadable. No new inspection was started.", "INVALID_CACHE_RESPONSE", response.status);
  }
  const parsed = savedBundleSchema.safeParse(data);
  if (!parsed.success || parsed.data.inspection.id !== id) {
    throw new RequestError("The saved inspection did not match the requested ID. No new inspection was started.", "INVALID_CACHE_RESPONSE", response.status);
  }
  return parsed.data;
}
