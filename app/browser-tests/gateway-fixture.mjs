import http from "node:http";

function program(inspection) {
  const id = inspection.id;
  if (inspection.status === "unavailable") {
    return `root = Investigation("${id}", "recovery_first", [overview, actions])\noverview = EvidenceOverview("${id}")\nactions = ActionBar("${id}")`;
  }
  if (inspection.status === "partial_evidence") {
    const retained = ["fields"];
    if (inspection.hasScreenshot) retained.push("capture");
    if (inspection.location) retained.push("location");
    return `root = Investigation("${id}", "gap_first", [overview, gaps, actions, ${retained.join(", ")}])\noverview = EvidenceOverview("${id}")\ngaps = EvidenceGaps("${id}")\nactions = ActionBar("${id}")\nfields = FieldObservations("${id}")${inspection.hasScreenshot ? `\ncapture = CaptureFrame("${id}")` : ""}${inspection.location ? `\nlocation = LocationEvidence("${id}")` : ""}`;
  }
  return `root = Investigation("${id}", "visual_first", [overview, actions, capture, fields, location])\noverview = EvidenceOverview("${id}")\nactions = ActionBar("${id}")\ncapture = CaptureFrame("${id}")\nfields = FieldObservations("${id}")\nlocation = LocationEvidence("${id}")`;
}

const port = Number(process.env.GATEWAY_PORT ?? 8790);
const server = http.createServer((req, res) => {
  if (req.url === "/health") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ mockGateway: true }));
    return;
  }
  if (req.method !== "POST" || req.url !== "/v1/chat/completions") {
    res.writeHead(404).end();
    return;
  }
  let body = "";
  req.on("data", (chunk) => {
    body += chunk;
    if (body.length > 512_000) req.destroy();
  });
  req.on("end", async () => {
    try {
      const request = JSON.parse(body);
      if (request.stream !== true) throw new Error("Expected an OpenUI streaming request");
      const content = request.messages.at(-1).content;
      const inspection = JSON.parse(content.slice(content.indexOf("{")));
      const generation = program(inspection);
      res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-store" });
      for (const [index, text] of generation.split(/(?<=\n)/).entries()) {
        res.write(`data: ${JSON.stringify({
          id: "chatcmpl_loopback_fixture",
          object: "chat.completion.chunk",
          created: 0,
          model: "openai/gpt-6.2-sol",
          choices: [{ index: 0, delta: index === 0 ? { role: "assistant", content: text } : { content: text }, finish_reason: null }],
        })}\n\n`);
        await new Promise((resolve) => setTimeout(resolve, 5));
      }
      res.write("data: [DONE]\n\n");
      res.end();
    } catch {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: { message: "Invalid mock Gateway request" } }));
    }
  });
});
server.listen(port, "127.0.0.1", () => console.log(`Loopback OpenUI Gateway fixture listening on ${port}; no external calls`));
