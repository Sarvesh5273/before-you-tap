import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent, type RefObject } from "react";
import { Renderer, useIsStreaming, type OpenUIError } from "@openuidev/react-lang";
import {
  ArrowRight,
  Check,
  ChevronRight,
  CircleAlert,
  ClipboardCheck,
  ClipboardPaste,
  ExternalLink,
  FileSearch,
  Focus,
  Globe2,
  Link2,
  LoaderCircle,
  LockKeyhole,
  ShieldCheck,
  X,
} from "lucide-react";
import { composeWorkspace, getSavedInspection, inspectUrl } from "./lib/api";
import { putRecent, readRecents, type RecentMetadata } from "./lib/recents";
import { shareInspectionBrief } from "./lib/share";
import { WORKFLOW_TIMEOUT_MS } from "../shared/timing";
import { expandedNextActions, safeOfficialResourceUrl, toCompositionInput, type Inspection } from "../shared/inspection";
import {
  ActionBarView,
  EvidenceGapsView,
  EvidenceOverviewView,
  DeterministicWorkspace,
  InspectionProvider,
  investigationLibrary,
  type WorkspaceAction,
} from "./openui/library";

type Phase = "idle" | "inspecting" | "restoring" | "composing" | "ready";
type CompositionOutcome = "composed" | "fallback" | "cancelled";

const steps = [
  { id: "request", label: "Request", number: "01" },
  { id: "capture", label: "Capture", number: "02" },
  { id: "compose", label: "Compose", number: "03" },
  { id: "review", label: "Review", number: "04" },
];

function Brand() {
  return (
    <div className="brand">
      <span className="brand-mark"><Link2 size={20} strokeWidth={2.4} aria-hidden="true" /><span /></span>
      <span className="brand-name">Before You Tap<span>Burn the Chat · buildathon</span></span>
    </div>
  );
}

function ProgressRail({ phase, hasEvidence, hasComposition, compositionFailed }: { phase: Phase; hasEvidence: boolean; hasComposition: boolean; compositionFailed: boolean }) {
  function stepState(id: string) {
    if (id === "request") return hasEvidence || phase !== "idle" ? "complete" : "current";
    if (id === "capture") return hasEvidence ? "complete" : phase === "inspecting" ? "current" : "pending";
    if (id === "compose") return hasComposition ? "complete" : compositionFailed ? "fallback" : phase === "composing" ? "current" : "pending";
    return hasEvidence ? "current" : "pending";
  }
  return (
    <ol className="progress-rail" aria-label="Investigation progress">
      {steps.map((step) => {
        const state = stepState(step.id);
        return <li key={step.id} className={`progress-step progress-step--${state}`} aria-current={state === "current" ? "step" : undefined}><span className="progress-number">{state === "complete" ? <Check size={13} aria-hidden="true" /> : step.number}</span><span>{step.label}</span>{state === "fallback" && <small>Fallback</small>}</li>;
      })}
    </ol>
  );
}

function LandingAside() {
  return (
    <aside className="landing-aside" aria-label="The inspection protocol" id="method">
      <div className="aside-caption">A LINK IS A PROMPT FOR EVIDENCE.</div>
      <p className="aside-headline">Read the return.<br />Not the rumor.</p>
      <ol className="inspection-protocol">
        <li><span>01</span><div><strong>Submit the URL</strong><p>Never your password, OTP, PIN, or card details.</p></div></li>
        <li><span>02</span><div><strong>Inspect the artifacts</strong><p>Review capture, DOM observations, and location evidence.</p></div></li>
        <li><span>03</span><div><strong>Keep the missing parts</strong><p>Partial is partial. Unavailable is not a clean bill.</p></div></li>
      </ol>
      <div className="aside-safety">NO TYPING INTO THE PAGE.<br />NO FORM SUBMISSION. JUST EVIDENCE.</div>
    </aside>
  );
}

function OpenUIStreamStatus() {
  const isStreaming = useIsStreaming();
  return <span className="sr-only" role="status" data-runtime-streaming={isStreaming ? "streaming" : "complete"}>{isStreaming ? "OpenUI is composing the workspace." : "OpenUI composition is complete; restoring the persisted inspection record."}</span>;
}

function useDialogFocus(open: boolean, dialogRef: RefObject<HTMLElement | null>, openerRef: RefObject<HTMLElement | null>, onClose: () => void) {
  useEffect(() => {
    if (!open) return;
    const opener = openerRef.current;
    const dialog = dialogRef.current;
    const focusFrame = requestAnimationFrame(() => dialog?.querySelector<HTMLElement>("button")?.focus());
    const handleKeys = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key !== "Tab" || !dialog) return;
      const focusable = Array.from(dialog.querySelectorAll<HTMLElement>("button:not([disabled]), a[href], input, summary, [tabindex]:not([tabindex='-1'])"));
      if (!focusable.length) return;
      event.preventDefault();
      const activeIndex = focusable.indexOf(document.activeElement as HTMLElement);
      const nextIndex = event.shiftKey
        ? activeIndex <= 0 ? focusable.length - 1 : activeIndex - 1
        : activeIndex === focusable.length - 1 ? 0 : activeIndex + 1;
      focusable[nextIndex]?.focus();
    };
    document.addEventListener("keydown", handleKeys);
    return () => {
      cancelAnimationFrame(focusFrame);
      document.removeEventListener("keydown", handleKeys);
      opener?.focus({ preventScroll: true });
    };
  }, [open, dialogRef, openerRef, onClose]);
}

function recentLabel(url: string): string {
  try { return new URL(url).hostname; } catch { return url.slice(0, 42); }
}

function SessionRecents({ items, onRestore, variant }: { items: RecentMetadata[]; onRestore: (id: string) => void; variant: "landing" | "menu" }) {
  if (!items.length) return null;
  const list = <ol>{items.map((item) => <li key={item.id}><button type="button" onClick={() => onRestore(item.id)} title={item.requestedUrl}><strong>{recentLabel(item.requestedUrl)}</strong><span>{item.isControlledDemo ? "Demonstration" : "Inspection"}{item.hasComposition ? " · saved UI" : " · evidence"}</span></button></li>)}</ol>;
  if (variant === "landing") return <section className="session-recents session-recents--landing" aria-label="Recent inspections this session"><h2>Recent this session <span>up to five</span></h2>{list}</section>;
  return <details className="session-recents session-recents--menu"><summary>Recent this session <span>{items.length}</span></summary>{list}</details>;
}

function App() {
  const [url, setUrl] = useState("");
  const [phase, setPhase] = useState<Phase>("idle");
  const [inspection, setInspection] = useState<Inspection | null>(null);
  const [composition, setComposition] = useState<string | null>(null);
  const [model, setModel] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [compositionError, setCompositionError] = useState<string | null>(null);
  const [restoredNotice, setRestoredNotice] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [recents, setRecents] = useState<RecentMetadata[]>(() => typeof window === "undefined" ? [] : readRecents(window.sessionStorage));
  const [captureOpen, setCaptureOpen] = useState(false);
  const [reportingOpen, setReportingOpen] = useState(false);
  const abortRef = useRef<AbortController | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const captureDialogRef = useRef<HTMLDivElement>(null);
  const captureOpenerRef = useRef<HTMLElement | null>(null);
  const reportingDialogRef = useRef<HTMLDivElement>(null);
  const reportingOpenerRef = useRef<HTMLElement | null>(null);

  const closeCapture = useCallback(() => setCaptureOpen(false), []);
  const closeReporting = useCallback(() => setReportingOpen(false), []);
  useDialogFocus(captureOpen, captureDialogRef, captureOpenerRef, closeCapture);
  useDialogFocus(reportingOpen, reportingDialogRef, reportingOpenerRef, closeReporting);

  const remember = useCallback((evidence: Inspection, hasComposition: boolean) => {
    setRecents(putRecent(evidence, hasComposition, window.sessionStorage));
  }, []);

  const reset = useCallback(() => {
    abortRef.current?.abort();
    setPhase("idle");
    setInspection(null);
    setComposition(null);
    setModel(null);
    setError(null);
    setCompositionError(null);
    setRestoredNotice(null);
    setCaptureOpen(false);
    setReportingOpen(false);
    requestAnimationFrame(() => inputRef.current?.focus());
  }, []);

  const runComposition = useCallback(async (evidence: Inspection, signal?: AbortSignal): Promise<CompositionOutcome> => {
    setPhase("composing");
    setCompositionError(null);
    try {
      const result = await composeWorkspace(toCompositionInput(evidence), signal, { onDelta: setComposition });
      setComposition(result.response);
      setModel(result.model);
      return "composed";
    } catch (caught) {
      if (caught instanceof DOMException && caught.name === "AbortError") return "cancelled";
      setComposition(null);
      setModel(null);
      setCompositionError(caught instanceof Error ? caught.message : "OpenUI composition was unavailable. The deterministic evidence report remains available.");
      return "fallback";
    } finally {
      const timedOut = signal?.reason instanceof DOMException && signal.reason.name === "TimeoutError";
      if (!signal?.aborted || timedOut) setPhase("ready");
    }
  }, []);

  const retryComposition = async () => {
    if (!inspection) return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setRestoredNotice(null);
    const outcome = await runComposition(inspection, controller.signal);
    if (outcome !== "cancelled") remember(inspection, outcome === "composed");
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const workflowTimer = window.setTimeout(() => controller.abort(new DOMException("Workflow deadline reached", "TimeoutError")), WORKFLOW_TIMEOUT_MS);
    setError(null);
    setCompositionError(null);
    setRestoredNotice(null);
    setInspection(null);
    setComposition(null);
    setModel(null);
    setPhase("inspecting");
    try {
      const result = await inspectUrl(url, controller.signal);
      if (controller.signal.aborted) return;
      setInspection(result);
      const outcome = await runComposition(result, controller.signal);
      if (outcome !== "cancelled") remember(result, outcome === "composed");
    } catch (caught) {
      if (caught instanceof DOMException && caught.name === "AbortError") return;
      setError(caught instanceof Error ? caught.message : "The inspection could not be completed. No result was accepted.");
      setPhase("idle");
    } finally {
      window.clearTimeout(workflowTimer);
    }
  };

  const restoreRecent = useCallback(async (id: string) => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setError(null);
    setCompositionError(null);
    setRestoredNotice(null);
    setComposition(null);
    setModel(null);
    setInspection(null);
    setPhase("restoring");
    try {
      const bundle = await getSavedInspection(id, controller.signal);
      if (controller.signal.aborted) return;
      setUrl(bundle.inspection.requestedUrl);
      setInspection(bundle.inspection);
      setComposition(bundle.composition?.response ?? null);
      setModel(bundle.composition?.model ?? null);
      setRestoredNotice(bundle.composition
        ? "Restored the saved evidence and OpenUI layout. No new inspection or composition was run."
        : "Restored saved evidence only. No saved OpenUI layout exists; the deterministic view is shown without creating one.");
      setPhase("ready");
      remember(bundle.inspection, Boolean(bundle.composition));
    } catch (caught) {
      if (caught instanceof DOMException && caught.name === "AbortError") return;
      setInspection(null);
      setPhase("idle");
      setError(caught instanceof Error ? caught.message : "The saved inspection could not be restored. No new inspection was started.");
    }
  }, [remember]);

  const handleAction = useCallback(async (action: WorkspaceAction) => {
    if (action.id === "new_inspection") return reset();
    if (action.id === "reporting_options") {
      reportingOpenerRef.current = document.activeElement as HTMLElement;
      setReportingOpen(true);
      return;
    }
    if (action.id !== "share_inspection" && action.id !== "copy_summary") return;
    if (!inspection) return;
    const result = await shareInspectionBrief(inspection, {
      secure: window.isSecureContext,
      share: navigator.share?.bind(navigator),
      clipboard: navigator.clipboard,
    });
    setToast(result.message);
  }, [inspection, reset]);

  const pasteUrl = async () => {
    setError(null);
    if (!window.isSecureContext || !navigator.clipboard?.readText) {
      setToast("Clipboard access is unavailable. Paste the URL manually.");
      return;
    }
    try {
      const value = await navigator.clipboard.readText();
      if (!value.trim()) {
        setToast("The clipboard has no URL to paste.");
        return;
      }
      setUrl(value);
      setToast("URL pasted from the clipboard.");
      inputRef.current?.focus();
    } catch {
      setToast("Clipboard access was denied. Paste the URL manually.");
    }
  };

  const clearUrl = () => {
    setUrl("");
    setError(null);
    setToast("URL cleared.");
    inputRef.current?.focus();
  };

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), 4500);
    return () => window.clearTimeout(timer);
  }, [toast]);

  useEffect(() => {
    if (phase !== "ready" || !inspection) return;
    const frame = requestAnimationFrame(() => document.querySelector<HTMLElement>("[data-result-title]")?.focus({ preventScroll: true }));
    return () => cancelAnimationFrame(frame);
  }, [phase, inspection]);

  const rendererError = useCallback((errors: OpenUIError[]) => {
    if (errors.some((item) => item.severity !== "warning")) {
      setComposition(null);
      setModel(null);
      const codes = [...new Set(errors.filter((item) => item.severity !== "warning").map((item) => item.code))].join(", ");
      setCompositionError(`The generated layout could not be rendered${codes ? ` (${codes})` : ""}. The deterministic evidence report remains available.`);
    }
  }, []);

  const persistedToolProvider = useMemo(() => inspection ? {
    get_persisted_inspection: async (args: Record<string, unknown>) => {
      if (args.id !== inspection.id) throw new Error("Persisted inspection ID does not match this workspace");
      return inspection;
    },
  } : undefined, [inspection]);

  const providerValue = inspection ? {
    inspection,
    model,
    onAction: (action: WorkspaceAction) => { void handleAction(action); },
    onOpenCapture: () => {
      captureOpenerRef.current = document.activeElement as HTMLElement;
      setCaptureOpen(true);
    },
  } : null;
  const reportingResources = inspection ? expandedNextActions(inspection).flatMap((action) => {
    if (action.id !== "open_official_resource") return [];
    const url = safeOfficialResourceUrl(action.url);
    return url ? [{ ...action, url }] : [];
  }) : [];

  return (
    <div className="app-shell">
      <header className="site-header">
        <Brand />
        <div className="header-meta"><span>Evidence over instinct.</span><a className="header-jump" href="#method">The protocol ↘</a></div>
      </header>

      <main>
        <div className="progress-wrap"><ProgressRail phase={phase} hasEvidence={Boolean(inspection)} hasComposition={Boolean(composition)} compositionFailed={Boolean(compositionError)} /></div>

        {!inspection && phase !== "inspecting" && phase !== "restoring" && (
          <section className="landing-grid">
            <div className="landing-copy">
              <div className="eyebrow"><Focus size={16} aria-hidden="true" /> URL inspection / read the return</div>
              <h1>DON'T<br />TAP <em>BLIND.</em></h1>
              <p className="hero-description">A suspicious link deserves more than a guess. Request the evidence. See what it asks for. Keep what is missing in view.</p>

              <form className="url-form" onSubmit={submit} noValidate>
                <div className="intake-label"><label htmlFor="url-input">Suspicious URL</label><div className="intake-controls"><button type="button" className="tool-button" onClick={pasteUrl}><ClipboardPaste size={15} aria-hidden="true" /> Paste</button><button type="button" className="tool-button" onClick={clearUrl} disabled={!url}><X size={15} aria-hidden="true" /> Clear</button></div></div>
                <div className={`url-input-wrap ${error ? "url-input-wrap--error" : ""}`}>
                  <Link2 size={20} aria-hidden="true" />
                  <input ref={inputRef} id="url-input" name="url" type="url" inputMode="url" autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={2048} required placeholder="https://example.com/suspicious-path" value={url} onChange={(event) => setUrl(event.target.value)} aria-describedby="url-hint url-error" />
                  <button type="submit" className="inspect-button">Inspect URL <ArrowRight size={18} aria-hidden="true" /></button>
                </div>
                <div className="form-support"><span id="url-hint"><LockKeyhole size={13} aria-hidden="true" /> No login. No typing into the page. No form submission.</span><span>HTTP / HTTPS only</span></div>
                {error && <div className="error-banner" id="url-error" role="alert"><CircleAlert size={19} aria-hidden="true" /><div><strong>Inspection not accepted</strong><p>{error}</p></div></div>}
              </form>

              <div className="proof-strip"><span><FileSearch size={16} aria-hidden="true" /> Actual evidence</span><span><Globe2 size={16} aria-hidden="true" /> Location limits</span><span><ClipboardCheck size={16} aria-hidden="true" /> Useful next steps</span></div>
              <SessionRecents items={recents} onRestore={(id) => { void restoreRecent(id); }} variant="landing" />
            </div>
            <LandingAside />
          </section>
        )}

        {(phase === "inspecting" || phase === "restoring") && !inspection && (
          <section className="inspection-loading" aria-live="polite">
            <div className="loading-orbit"><LoaderCircle size={40} className="spin" aria-hidden="true" /></div>
            <div className="eyebrow">{phase === "restoring" ? "Reading the local session cache" : "Inspection request submitted"}</div>
            <h1>{phase === "restoring" ? "Restoring saved evidence." : "Waiting for inspection evidence."}</h1>
            <p>{phase === "restoring" ? "No new inspection or model composition is running. Missing or expired cache entries are reported without re-running either one." : "No progress percentage is invented. Inspection waits up to 65 seconds; the complete workflow is capped at 75 seconds."}</p>
            <div className="loading-url"><Link2 size={15} aria-hidden="true" /> {url}</div>
            <button type="button" className="text-button" onClick={reset}>Stop waiting</button><p className="cancel-note">This stops waiting in your browser. It does not cancel service work already started or reverse any charge.</p>
          </section>
        )}

        {inspection && providerValue && (
          <section className="workspace-shell" aria-label="Investigation workspace">
            <div className="workspace-toolbar">
              <div className="workspace-toolbar-meta"><span className="workspace-label">{inspection.isControlledDemo ? "Controlled demonstration" : "Inspection response"}</span><SessionRecents items={recents} onRestore={(id) => { void restoreRecent(id); }} variant="menu" /></div>
              <div className="workspace-tools"><span className={`composition-origin ${composition && phase !== "composing" ? "composition-origin--generated" : ""}`}>{composition && phase !== "composing" ? <><ShieldCheck size={14} aria-hidden="true" /> OpenUI streamed workspace</> : phase === "composing" ? <><LoaderCircle size={14} className="spin" aria-hidden="true" /> Composing the workspace…</> : <><FileSearch size={14} aria-hidden="true" /> Deterministic evidence view</>}</span><button type="button" className="text-button" onClick={reset}>New inspection <ChevronRight size={15} aria-hidden="true" /></button></div>
            </div>

            {compositionError && <div className="composition-warning" role="status"><CircleAlert size={19} aria-hidden="true" /><div><strong>Generated layout unavailable</strong><p>{compositionError}</p></div><button type="button" className="button button--secondary" onClick={retryComposition}>Retry OpenUI</button></div>}
            {restoredNotice && <div className="session-restore-note" role="status"><Check size={17} aria-hidden="true" />{restoredNotice}</div>}

            <InspectionProvider value={providerValue}>
              {phase === "composing" && (
                <div className={`generated-workspace pending-workspace generated-workspace--${inspection.status === "partial_evidence" ? "gap_first" : inspection.status === "unavailable" ? "recovery_first" : "pending"}`}>
                  <div className="generated-section"><EvidenceOverviewView inspection={inspection} /></div>
                  {inspection.status === "partial_evidence" && <div className="generated-section"><EvidenceGapsView inspection={inspection} /></div>}
                  <div className="generated-section"><ActionBarView inspection={inspection} onAction={providerValue.onAction} /></div>
                  <div className="generated-section workspace-skeleton" role="status">
                    <span>OpenUI is arranging the evidence…</span>
                    <div aria-hidden="true" />
                  </div>
                </div>
              )}
              {composition ? (
                <Renderer.Root response={composition} library={investigationLibrary} isStreaming={phase === "composing"} toolProvider={persistedToolProvider} onError={rendererError}>
                  {phase !== "composing" && <Renderer.Content />}
                  {phase !== "composing" && <Renderer.QueryLoading><span className="query-loader">Restoring inspection record…</span></Renderer.QueryLoading>}
                  <OpenUIStreamStatus />
                </Renderer.Root>
              ) : phase !== "composing" && <DeterministicWorkspace {...providerValue} />}
            </InspectionProvider>
          </section>
        )}
      </main>

      <footer className="site-footer"><span>Before You Tap</span><p>Inspection observations are not a safety, authenticity, or fraud determination.</p><a href="https://cybercrime.gov.in" target="_blank" rel="noreferrer">India cybercrime resource <ExternalLink size={12} aria-hidden="true" /></a></footer>

      {toast && <div className="toast" role="status"><Check size={17} aria-hidden="true" />{toast}</div>}
      {captureOpen && inspection?.screenshotDataUrl && (
        <div ref={captureDialogRef} className="capture-modal" role="dialog" aria-modal="true" aria-label="Returned inspection screenshot" onMouseDown={(event) => { if (event.currentTarget === event.target) closeCapture(); }}>
          <div className="capture-modal-panel"><button type="button" className="modal-close" autoFocus onClick={closeCapture}>Close <span aria-hidden="true">×</span></button><img src={inspection.screenshotDataUrl} alt="Enlarged screenshot returned by the inspection service" /></div>
        </div>
      )}
      {reportingOpen && inspection && (
        <div ref={reportingDialogRef} className="reporting-backdrop" role="dialog" aria-modal="true" aria-labelledby="reporting-title" onMouseDown={(event) => { if (event.currentTarget === event.target) closeReporting(); }}>
          <section className="reporting-sheet">
            <button type="button" className="sheet-close" autoFocus onClick={closeReporting}>Close reporting options <X size={16} aria-hidden="true" /></button>
            <div className="section-kicker">Official next steps</div>
            <h2 id="reporting-title">Choose where to report.</h2>
            <p className="reporting-disclaimer">These links open official resources or your phone app. Nothing is submitted by this application.</p>
            <ul className="reporting-list">
              {reportingResources.map((action, index) => {
                const href = action.url!;
                const telephone = href.startsWith("tel:");
                return <li key={`${action.url}-${index}`}><a href={href} target={telephone ? undefined : "_blank"} rel={telephone ? undefined : "noopener noreferrer"}><strong>{action.label}</strong><span>{telephone ? "If money was lost, call 1930 and contact your bank. Receiving money requires no PIN." : href.includes("sancharsaathi") ? "Report suspected fraud through Chakshu within 30 days." : "Use the official cybercrime reporting portal."}</span><ExternalLink size={17} aria-hidden="true" /></a></li>;
              })}
            </ul>
          </section>
        </div>
      )}
    </div>
  );
}

export default App;
