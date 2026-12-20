import http from "node:http";

const screenshot = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
const nextActions = [
  { id: "copy_summary", label: "Copy evidence summary", url: null },
  { id: "open_official_resource", label: "Open cybercrime.gov.in", url: "https://cybercrime.gov.in/" },
  { id: "new_inspection", label: "Inspect another URL", url: null },
];
const base = {
  schemaVersion: 1,
  isControlledDemo: true,
  observedAt: "2026-12-20T08:00:00Z",
  missingComponents: [],
  unavailableReason: null,
  notes: ["Controlled local browser fixture. No provider request was made."],
  nextActions,
};

function responseFor(url) {
  if (url.includes("captured.test")) return {
    ...base,
    id: "browser-captured",
    requestedUrl: url,
    status: "evidence_captured",
    screenshotDataUrl: screenshot,
    fields: [
      { category: "password", rule: "type=password", formAction: "https://captured.test/submit" },
      { category: "otp", rule: "autocomplete=one-time-code", formAction: null },
      { category: "payment", rule: "label~cvv", formAction: "https://captured.test/payment" },
    ],
    location: { level: "sampled", adequate: true, label: "sampled exit—not same-session confirmation", normalizedCountry: "IN" },
  };
  if (url.includes("partial.test")) return {
    ...base,
    id: "browser-partial",
    requestedUrl: url,
    status: "partial_evidence",
    screenshotDataUrl: null,
    fields: [{ category: "password", rule: "type=password", formAction: null }],
    location: { level: "unconfirmed", adequate: false, label: "Location could not be confirmed", normalizedCountry: null },
    missingComponents: ["screenshot", "location_agreement"],
  };
  return {
    ...base,
    id: "browser-unavailable",
    requestedUrl: url,
    status: "unavailable",
    screenshotDataUrl: null,
    fields: [],
    location: null,
    missingComponents: [],
    unavailableReason: "blocked",
    notes: ["The controlled fixture returned no usable page evidence."],
  };
}

const server = http.createServer((req, res) => {
  if (req.url === "/api/health") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ controlledDemo: true }));
    return;
  }
  if (req.method !== "POST" || req.url !== "/api/inspect") {
    res.writeHead(404).end();
    return;
  }
  let body = "";
  req.on("data", (chunk) => { body += chunk; });
  req.on("end", () => {
    let url;
    try { url = JSON.parse(body).url; } catch { url = ""; }
    res.setHeader("Content-Type", "application/json");
    if (url.includes("http-error.test")) {
      res.writeHead(503);
      res.end(JSON.stringify({ error: "controlled upstream error" }));
      return;
    }
    if (url.includes("invalid-json.test")) {
      res.writeHead(200);
      res.end("not-json");
      return;
    }
    if (url.includes("invalid-shape.test")) {
      res.writeHead(200);
      res.end(JSON.stringify({ status: "evidence_captured" }));
      return;
    }
    res.writeHead(200);
    res.end(JSON.stringify(responseFor(url)));
  });
});
const port = Number(process.env.INSPECTION_PORT ?? 8787);
server.listen(port, "127.0.0.1", () => console.log(`Controlled browser fixture listening on ${port}; no provider calls`));
