export function openUIProgram(id: string, status: "evidence_captured" | "partial_evidence" | "unavailable" = "evidence_captured", composition: "visual_first" | "field_first" | "gap_first" | "recovery_first" = "visual_first") {
  if (status === "unavailable") {
    return `root = Investigation("${id}", "recovery_first", [overview, actions])
overview = EvidenceOverview("${id}")
actions = ActionBar("${id}")`;
  }
  if (status === "partial_evidence") {
    return `root = Investigation("${id}", "gap_first", [overview, gaps, actions, fields, location])
overview = EvidenceOverview("${id}")
gaps = EvidenceGaps("${id}")
actions = ActionBar("${id}")
fields = FieldObservations("${id}")
location = LocationEvidence("${id}")`;
  }
  return `root = Investigation("${id}", "${composition}", [overview, actions, ${composition === "field_first" ? "fields, capture" : "capture, fields"}, location])
overview = EvidenceOverview("${id}")
actions = ActionBar("${id}")
capture = CaptureFrame("${id}")
fields = FieldObservations("${id}")
location = LocationEvidence("${id}")`;
}

export function persistedProgram(program: string, id: string) {
  const lines = program.split("\n");
  lines[0] = lines[0].replace("])", ", record])");
  lines.push("record = PersistedInspection(persisted.id)", `persisted = Query("get_persisted_inspection", {"id": "${id}"}, null)`);
  return lines.join("\n");
}

export function compositionSSE(program: string, id: string, model = "typed-renderer-test-double") {
  const split = program.indexOf("\n");
  const response = persistedProgram(program, id);
  return [
    `event: delta\ndata: ${JSON.stringify({ text: program.slice(0, split + 1) })}\n`,
    `event: delta\ndata: ${JSON.stringify({ text: program.slice(split + 1) })}\n`,
    `event: done\ndata: ${JSON.stringify({ response, model })}\n`,
  ].join("\n");
}

export const streamingContentType = "text/event-stream; charset=utf-8";
