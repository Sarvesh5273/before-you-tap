import { createContext, useContext, type ReactNode } from "react";
import { createLibrary, defineComponent } from "@openuidev/react-lang";
import { z } from "zod/v4";
import {
  ArrowUpRight,
  Camera,
  Check,
  Clipboard,
  Crosshair,
  ExternalLink,
  FileWarning,
  Fingerprint,
  Globe2,
  ImageOff,
  KeyRound,
  Landmark,
  LockKeyhole,
  Maximize2,
  Phone,
  RotateCcw,
  ShieldAlert,
} from "lucide-react";
import {
  categoryLabels,
  expandedNextActions,
  formatObservationTime,
  humanizeMissingComponent,
  humanizeUnavailableReason,
  inspectionHeadline,
  safeOfficialResourceUrl,
  usableScreenshot,
  type Inspection,
  type NextAction,
} from "../../shared/inspection.js";

export type WorkspaceAction = Omit<NextAction, "id"> & { id: NextAction["id"] | "share_inspection" | "reporting_options" };
export type InspectionActionHandler = (action: WorkspaceAction) => void;

type InspectionContextValue = {
  inspection: Inspection;
  onAction: InspectionActionHandler;
  onOpenCapture: () => void;
  model?: string | null;
};

const InspectionContext = createContext<InspectionContextValue | null>(null);

export function InspectionProvider({ value, children }: { value: InspectionContextValue; children: ReactNode }) {
  return <InspectionContext.Provider value={value}>{children}</InspectionContext.Provider>;
}

function useInspection(inspectionId: string): InspectionContextValue | null {
  const context = useContext(InspectionContext);
  return context?.inspection.id === inspectionId ? context : null;
}

function MismatchedInspection() {
  return <div className="openui-mismatch" role="alert">This generated section does not belong to the current inspection.</div>;
}

const idProp = z.string().describe("Exact inspection ID supplied by the host; never a URL or factual prose");
const categoryIcons = { password: LockKeyhole, otp: KeyRound, payment: Landmark };

export function EvidenceOverviewView({ inspection }: { inspection: Inspection }) {
  return (
    <section className="evidence-overview" aria-labelledby="result-title">
      <div className="overview-copy">
        <div className="section-kicker"><Crosshair size={15} aria-hidden="true" /> Investigation result</div>
        <h1 id="result-title" data-result-title tabIndex={-1}>{inspectionHeadline(inspection)}</h1>
        <p className="url-readout" title={inspection.requestedUrl}>{inspection.requestedUrl}</p>
        <div className="summary-meta">
          <span>{formatObservationTime(inspection.observedAt)}</span>
          <span>{inspection.status === "unavailable" ? "Form extraction not performed" : `${inspection.fields.length} form observation${inspection.fields.length === 1 ? "" : "s"}`}</span>
        </div>
        {inspection.isControlledDemo && <div className="demo-notice"><ShieldAlert size={16} aria-hidden="true" /> Controlled demonstration — not live provider evidence.</div>}
        {inspection.unavailableReason && <div className="unavailable-reason"><FileWarning size={17} aria-hidden="true" /><div><strong>{humanizeUnavailableReason(inspection.unavailableReason)}</strong><span>No screenshot, form findings, or location conclusion is presented.</span></div></div>}
        <p className="evidence-disclaimer">Observations describe this response only, not safety, authenticity, or fraud. <strong>Geo-cloaking / anti-cloaking: not demonstrated.</strong></p>
      </div>
      <span className={`status-seal status-seal--${inspection.status}`}><Fingerprint size={17} aria-hidden="true" />{inspection.isControlledDemo ? "Demonstration" : "Observed response"}</span>
    </section>
  );
}

export const EvidenceOverview = defineComponent({
  name: "EvidenceOverview",
  description: "Required concise result heading, source label, request, formatted time, observation count, and anti-cloaking limitation.",
  props: z.object({ inspectionId: idProp }),
  component: ({ props }) => {
    const context = useInspection(props.inspectionId);
    return context ? <EvidenceOverviewView inspection={context.inspection} /> : <MismatchedInspection />;
  },
});

export function ActionBarView({ inspection, onAction }: { inspection: Inspection; onAction: InspectionActionHandler }) {
  const hasReportingOptions = expandedNextActions(inspection).some((action) => action.id === "open_official_resource" && safeOfficialResourceUrl(action.url));
  return (
    <section className="action-bar" aria-label="Inspection actions">
      <div className="action-buttons">
        <button type="button" className="button button--primary action-copy" onClick={() => onAction({ id: "share_inspection", label: "Share inspection brief", url: null })}><Clipboard size={17} aria-hidden="true" /><span>Share inspection brief</span></button>
        <button type="button" className="button button--primary action-official" onClick={() => onAction({ id: "reporting_options", label: "Reporting options", url: null })} disabled={!hasReportingOptions} title={!hasReportingOptions ? "No official reporting options were supplied" : undefined}><ExternalLink size={17} aria-hidden="true" /><span>Reporting options</span></button>
        <button type="button" className="button button--secondary action-new" onClick={() => onAction({ id: "new_inspection", label: "New inspection", url: null })}><RotateCcw size={17} aria-hidden="true" /><span>New inspection</span></button>
      </div>
    </section>
  );
}

export const ActionBar = defineComponent({
  name: "ActionBar",
  description: "Required early service-owned next actions. Use immediately after the concise summary, or after EvidenceGaps for partial results.",
  props: z.object({ inspectionId: idProp }),
  component: ({ props }) => {
    const context = useInspection(props.inspectionId);
    return context ? <ActionBarView inspection={context.inspection} onAction={context.onAction} /> : <MismatchedInspection />;
  },
});

export function EvidenceGapsView({ inspection }: { inspection: Inspection }) {
  return (
    <section className="evidence-gaps" aria-labelledby="gaps-title">
      <FileWarning size={20} aria-hidden="true" />
      <div><h2 id="gaps-title">Evidence needs attention</h2><p>{inspection.missingComponents.length ? `Unavailable: ${inspection.missingComponents.map(humanizeMissingComponent).join(", ")}.` : "This result has limitations."} Retained evidence remains below.</p></div>
    </section>
  );
}

export const EvidenceGaps = defineComponent({
  name: "EvidenceGaps",
  description: "Required for partial evidence. Promotes missing components immediately after the summary and before optional retained evidence.",
  props: z.object({ inspectionId: idProp }),
  component: ({ props }) => {
    const context = useInspection(props.inspectionId);
    return context ? <EvidenceGapsView inspection={context.inspection} /> : <MismatchedInspection />;
  },
});

export function CaptureFrameView({ inspection, onOpenCapture }: { inspection: Inspection; onOpenCapture: () => void }) {
  const screenshot = usableScreenshot(inspection);
  return (
    <section className="capture-frame" aria-labelledby="capture-title">
      <div className="capture-chrome"><div className="window-dots" aria-hidden="true"><i /><i /><i /></div><span id="capture-title"><Camera size={14} aria-hidden="true" /> Returned capture</span>{screenshot && <button type="button" className="icon-button" onClick={onOpenCapture} aria-label="Enlarge screenshot"><Maximize2 size={18} /></button>}</div>
      {screenshot ? <button type="button" className="capture-image-button" onClick={onOpenCapture} aria-label="Open a larger view of the returned screenshot"><img src={screenshot} alt="Screenshot returned by the inspection service" className="capture-image" /></button> : <div className="capture-empty"><ImageOff size={30} aria-hidden="true" /><strong>Unsupported screenshot format</strong><span>The returned image was not a supported PNG or JPEG data image.</span></div>}
      <div className="capture-caption"><span>Returned artifact</span><span>No typing · no login · no submission</span></div>
    </section>
  );
}

export const CaptureFrame = defineComponent({
  name: "CaptureFrame",
  description: "Optional only when a screenshot was returned or a supplied image format is unsupported. Never use for unavailable results or a missing screenshot.",
  props: z.object({ inspectionId: idProp }),
  component: ({ props }) => {
    const context = useInspection(props.inspectionId);
    return context ? <CaptureFrameView inspection={context.inspection} onOpenCapture={context.onOpenCapture} /> : <MismatchedInspection />;
  },
});

export function FieldObservationsView({ inspection }: { inspection: Inspection }) {
  const counts = {
    password: inspection.fields.filter((field) => field.category === "password").length,
    otp: inspection.fields.filter((field) => field.category === "otp").length,
    payment: inspection.fields.filter((field) => field.category === "payment").length,
  };
  return (
    <section className="field-observations" aria-labelledby="field-title">
      <div className="section-heading"><div><div className="section-kicker"><Fingerprint size={15} aria-hidden="true" /> DOM observations</div><h2 id="field-title">What the returned page asks for</h2></div></div>
      <div className="field-counts" aria-label="Observation counts">{(Object.keys(counts) as Array<keyof typeof counts>).map((category) => { const Icon = categoryIcons[category]; return <div className={`field-count field-count--${category}`} key={category}><Icon size={18} aria-hidden="true" /><span>{categoryLabels[category]}</span><strong>{counts[category]}</strong></div>; })}</div>
      {inspection.fields.length === 0 ? <div className="observation-empty"><Check size={20} aria-hidden="true" /><div><strong>No matching form fields reported</strong><p>This describes only matched fields in the returned DOM.</p></div></div> : <div className="observation-list">{inspection.fields.map((field, index) => { const Icon = categoryIcons[field.category]; return <article className="observation-row" key={`${field.category}-${field.rule}-${index}`}><div className={`observation-icon observation-icon--${field.category}`}><Icon size={17} aria-hidden="true" /></div><div><span className="observation-category">{categoryLabels[field.category]}</span><code>{field.rule}</code></div><div className="form-action"><span>Form action</span><code title={field.formAction ?? undefined}>{field.formAction ?? "Not reported"}</code></div></article>; })}</div>}
      <p className="section-footnote">These fields can occur on legitimate pages. Presence alone is not evidence of fraud.</p>
    </section>
  );
}

export const FieldObservations = defineComponent({
  name: "FieldObservations",
  description: "Optional for captured or partial responses with DOM extraction. Deterministic field counts and form actions; never use for unavailable results.",
  props: z.object({ inspectionId: idProp }),
  component: ({ props }) => {
    const context = useInspection(props.inspectionId);
    return context ? <FieldObservationsView inspection={context.inspection} /> : <MismatchedInspection />;
  },
});

export function LocationEvidenceView({ inspection }: { inspection: Inspection }) {
  const location = inspection.location;
  if (!location) return null;
  return (
    <section className="location-evidence" aria-labelledby="location-title">
      <div><div className="section-kicker"><Globe2 size={15} aria-hidden="true" /> Location context</div><h2 id="location-title">{location.level === "sampled" ? "Sampled exit" : "Location unconfirmed"}</h2></div>
      <dl><div><dt>Country</dt><dd>{location.normalizedCountry ?? "Not reported"}</dd></div><div><dt>Adequate</dt><dd>{location.adequate ? "Yes" : "No"}</dd></div></dl>
      <p>{location.label}. Requested proxy settings are not proof of exit; sampled evidence is not same-session confirmation.</p>
    </section>
  );
}

export const LocationEvidence = defineComponent({
  name: "LocationEvidence",
  description: "Optional only when location evidence exists. Displays reported country, adequacy, and sampled or unconfirmed limitations without inferring an exit.",
  props: z.object({ inspectionId: idProp }),
  component: ({ props }) => {
    const context = useInspection(props.inspectionId);
    return context ? <LocationEvidenceView inspection={context.inspection} /> : <MismatchedInspection />;
  },
});

export function RecordDetailsView({ inspection, model, persisted = false }: { inspection: Inspection; model?: string | null; persisted?: boolean }) {
  return (
    <details className="record-details" data-persisted-record={persisted ? inspection.id : undefined}>
      <summary>Record, provenance &amp; technical details</summary>
      <div className="record-content"><dl><div><dt>Inspection ID</dt><dd>{inspection.id}</dd></div><div><dt>Observed at</dt><dd>{inspection.observedAt ?? "Not reported"}</dd></div><div><dt>Response schema</dt><dd>Version {inspection.schemaVersion}</dd></div>{model && <div><dt>Composition model</dt><dd>{model}</dd></div>}{inspection.unavailableReason && <div><dt>Raw unavailable reason</dt><dd>{inspection.unavailableReason}</dd></div>}</dl>{persisted && <p className="query-confirmation">Persisted inspection loaded. No new inspection was requested.</p>}{inspection.notes.length > 0 && <ul>{inspection.notes.map((note, index) => <li key={`${index}-${note}`}>{note}</li>)}</ul>}<p>Geo-cloaking / anti-cloaking is not demonstrated.</p></div>
    </details>
  );
}

export const PersistedInspection = defineComponent({
  name: "PersistedInspection",
  description: "Host-owned post-stream record disclosure. Its ID comes from the host persisted-inspection Query, never from a new inspection request.",
  props: z.object({ inspectionId: idProp }),
  component: ({ props }) => {
    const context = useInspection(props.inspectionId);
    return context ? <RecordDetailsView inspection={context.inspection} model={context.model} persisted /> : <MismatchedInspection />;
  },
});

const sectionSchema = z.array(z.union([EvidenceOverview.ref, ActionBar.ref, EvidenceGaps.ref, CaptureFrame.ref, FieldObservations.ref, LocationEvidence.ref])).min(2).max(6).describe("State-appropriate ordered sections; do not add PersistedInspection because the host adds it after streaming");

export const Investigation = defineComponent({
  name: "Investigation",
  description: "Root state-specific investigation. Summary and actions lead; partial promotes gaps; unavailable omits capture, fields, and location entirely.",
  props: z.object({
    inspectionId: idProp,
    composition: z.enum(["visual_first", "field_first", "gap_first", "recovery_first"]).describe("Semantic investigation layout, not cosmetic density; must match inspection status and narrative emphasis"),
    sections: sectionSchema,
  }),
  component: ({ props, renderNode }) => {
    const context = useInspection(props.inspectionId);
    if (!context) return <MismatchedInspection />;
    return <div className={`generated-workspace generated-workspace--${props.composition}`}>{props.sections.map((section, index) => <div className="generated-section" key={index}>{renderNode(section)}</div>)}</div>;
  },
});

export function DeterministicWorkspace({ inspection, onAction, onOpenCapture, model }: InspectionContextValue) {
  const sections: ReactNode[] = [<EvidenceOverviewView key="overview" inspection={inspection} />];
  if (inspection.status === "partial_evidence") sections.push(<EvidenceGapsView key="gaps" inspection={inspection} />);
  sections.push(<ActionBarView key="actions" inspection={inspection} onAction={onAction} />);
  if (inspection.status !== "unavailable") {
    if (inspection.screenshotDataUrl) sections.push(<CaptureFrameView key="capture" inspection={inspection} onOpenCapture={onOpenCapture} />);
    sections.push(<FieldObservationsView key="fields" inspection={inspection} />);
    if (inspection.location) sections.push(<LocationEvidenceView key="location" inspection={inspection} />);
  }
  sections.push(<RecordDetailsView key="record" inspection={inspection} model={model} />);
  const composition = inspection.status === "unavailable" ? "recovery_first" : inspection.status === "partial_evidence" ? "gap_first" : usableScreenshot(inspection) ? "visual_first" : "field_first";
  return <div className={`generated-workspace generated-workspace--${composition}`}>{sections.map((section, index) => <div className="generated-section" key={index}>{section}</div>)}</div>;
}

export const investigationLibrary = createLibrary({
  root: "Investigation",
  components: [Investigation, EvidenceOverview, ActionBar, EvidenceGaps, CaptureFrame, FieldObservations, LocationEvidence, PersistedInspection],
});

export const compositionPromptOptions = {
  preamble: "Compose an editorial, state-specific forensic investigation in OpenUI Lang. The host owns every fact and headline and adds the persisted record Query after streaming. Choose a meaningful composition variant, evidence sections, and their order. Never emit factual prose, a URL, a headline, a safety/fraud verdict, score, PersistedInspection, or Query. Use the exact inspection ID. Captured evidence uses visual_first when a screenshot is the best review lead, or field_first when sensitive fields lead. Partial evidence uses gap_first with EvidenceGaps immediately after the summary. Unavailable evidence uses recovery_first with only EvidenceOverview and ActionBar. ActionBar appears next except partial evidence, where EvidenceGaps is between them. Never repeat a section.",
  additionalRules: [
    "For captured evidence, choose visual_first with capture before fields for visual review, or field_first with fields before capture for credential/payment observation review. The variant and section order must agree.",
    "For captured evidence, include useful CaptureFrame, FieldObservations, and LocationEvidence only when those facts exist.",
    "For partial evidence, EvidenceGaps is mandatory; include only retained evidence sections and omit missing components.",
    "For unavailable evidence, CaptureFrame, FieldObservations, LocationEvidence, and EvidenceGaps are forbidden.",
    "Controlled demonstrations retain their deterministic demonstration label and anti-cloaking limitation.",
  ],
  examples: [
    "root = Investigation(\"inspection_123\", \"gap_first\", [overview, gaps, actions, capture, fields])\noverview = EvidenceOverview(\"inspection_123\")\ngaps = EvidenceGaps(\"inspection_123\")\nactions = ActionBar(\"inspection_123\")\ncapture = CaptureFrame(\"inspection_123\")\nfields = FieldObservations(\"inspection_123\")",
    "root = Investigation(\"inspection_123\", \"recovery_first\", [overview, actions])\noverview = EvidenceOverview(\"inspection_123\")\nactions = ActionBar(\"inspection_123\")",
  ],
};
