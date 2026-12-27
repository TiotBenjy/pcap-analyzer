import { useSyncExternalStore } from 'react';
import { ApiError } from '../api/client';
import { cancelImport, streamImportEvents } from '../api/sessions';
import type { AnomalyInfo } from '../api/types/AnomalyInfo';
import type { ImportEvent } from '../api/types/ImportEvent';
import type { ImportProgress } from '../api/types/ImportProgress';

// Running import, kept outside React so that it survives closing the import wizard and changing
// views. The AppShell shows a discreet indicator that reopens the progress.

export type PickKind = 'folder' | 'file';
/**
 * `lost`: the event stream ended (or the connection dropped) without a final event; the import
 * may still be running on the backend, and `trackImport` reconnects to it.
 */
export type ImportStatus = 'running' | 'cancelling' | 'done' | 'failed' | 'lost';
export type ImportResult = Extract<ImportEvent, { type: 'done' }>;

/** Warnings kept for the log; further ones are only counted. */
export const MAX_WARNINGS = 500;

/** What the tracked job does: an import or an append, or a re-analysis (ADR-069). */
export type TrackedKind = 'import' | 'reanalyze';

export interface TrackedImport {
  sessionId: string;
  name: string;
  kind: TrackedKind;
  status: ImportStatus;
  progress: ImportProgress | null;
  warnings: AnomalyInfo[];
  warningCount: number;
  result: ImportResult | null;
  /** Backend message of a `failed` event. */
  error: string | null;
  /** `failed` event of a cancelled re-analysis: the session is unchanged. */
  cancelled: boolean;
  /** 404 that ended the stream (`failed` without a backend message). */
  streamError: Error | null;
  /** Last cancel request failed. */
  cancelError: Error | null;
}

/** Session that the wizard adds chunks to (ADR-040), instead of creating one. */
export interface AppendTarget {
  sessionId: string;
  name: string;
}

export interface ImportState {
  current: TrackedImport | null;
  wizardOpen: boolean;
  wizardKind: PickKind;
  appendTo: AppendTarget | null;
}

let state: ImportState = { current: null, wizardOpen: false, wizardKind: 'folder', appendTo: null };
let controller: AbortController | null = null;
const listeners = new Set<() => void>();
const settledListeners = new Set<(imp: TrackedImport) => void>();

function set(next: Partial<ImportState>): void {
  state = { ...state, ...next };
  listeners.forEach((l) => {
    l();
  });
}

function update(sessionId: string, patch: (cur: TrackedImport) => Partial<TrackedImport>): void {
  const cur = state.current;
  if (cur?.sessionId !== sessionId) return; // stale stream of a replaced import
  const next = { ...cur, ...patch(cur) };
  set({ current: next });
  if (!isActive(next) && isActive(cur)) {
    settledListeners.forEach((l) => {
      l(next);
    });
  }
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function getImportState(): ImportState {
  return state;
}

export function useImportState(): ImportState {
  return useSyncExternalStore(subscribe, getImportState, getImportState);
}

/** Called when the tracked import stops being active (done, failed, lost). Returns an unsubscribe. */
export function onImportSettled(listener: (imp: TrackedImport) => void): () => void {
  settledListeners.add(listener);
  return () => settledListeners.delete(listener);
}

export function isActive(imp: TrackedImport | null): boolean {
  return imp !== null && (imp.status === 'running' || imp.status === 'cancelling');
}

/** Share of bytes read, 0..1 (0 while unknown). */
export function importFraction(done: number, total: number): number {
  return total > 0 ? Math.min(1, Math.max(0, done / total)) : 0;
}

/** True while the end-of-import steps run (indexes, pairing, derived tables). */
export function isFinalizing(p: ImportProgress): boolean {
  return p.phase === 'finalizing' && p.steps_total > 0;
}

/**
 * Fraction shown by the progress bar: bytes read, then the share of end-of-import steps
 * finished once they run (the bar would otherwise stay full while they last).
 */
export function progressFraction(p: ImportProgress | null): number {
  if (p === null) return 0;
  if (isFinalizing(p)) return importFraction(p.steps_done, p.steps_total);
  return importFraction(p.bytes_done, p.bytes_total);
}

/**
 * Warnings found so far: the backend lists a bounded number (and a few per code and chunk) but
 * counts them all in the progress; the final event counts every anomaly of the session.
 */
export function warningTotal(imp: Pick<TrackedImport, 'warningCount' | 'progress' | 'result'>): number {
  return Math.max(imp.warningCount, imp.progress?.warnings_found ?? 0, imp.result?.anomalies ?? 0);
}

/** 1-based number of the step running (the last one once all are finished). */
export function stepNumber(p: ImportProgress): number {
  return Math.min(p.steps_total, p.steps_done + (p.step === null ? 0 : 1));
}

function onEvent(sessionId: string, ev: ImportEvent): void {
  switch (ev.type) {
    case 'progress': {
      const {
        bytes_done,
        bytes_total,
        chunk_index,
        chunk_count,
        chunk_name,
        packets,
        rate_bps,
        eta_s,
        phase,
        step,
        steps_done,
        steps_total,
        warnings_found,
      } = ev;
      const progress: ImportProgress = {
        bytes_done,
        bytes_total,
        chunk_index,
        chunk_count,
        chunk_name,
        packets,
        rate_bps,
        eta_s,
        phase,
        step,
        steps_done,
        steps_total,
        warnings_found,
      };
      update(sessionId, () => ({ progress }));
      break;
    }
    case 'warning': {
      const warning: AnomalyInfo = {
        id: ev.id,
        code: ev.code,
        chunk: ev.chunk,
        ts_us: ev.ts_us,
        detail: ev.detail,
        reason: ev.reason,
      };
      update(sessionId, (cur) => ({
        warnings: cur.warnings.length < MAX_WARNINGS ? [...cur.warnings, warning] : cur.warnings,
        warningCount: cur.warningCount + 1,
      }));
      break;
    }
    case 'done':
      update(sessionId, () => ({ status: 'done', result: ev }));
      break;
    case 'failed':
      update(sessionId, () => ({ status: 'failed', error: ev.message, cancelled: ev.cancelled === true }));
      break;
  }
}

/**
 * Follows the events of an import (just started, or found `importing` in the sessions list), or
 * of a re-analysis (`kind`). Replaces any previously tracked import.
 */
export function trackImport(sessionId: string, name: string, kind: TrackedKind = 'import'): void {
  controller?.abort();
  const ctrl = new AbortController();
  controller = ctrl;
  set({
    current: {
      sessionId,
      name,
      kind,
      status: 'running',
      progress: null,
      warnings: [],
      warningCount: 0,
      result: null,
      error: null,
      cancelled: false,
      streamError: null,
      cancelError: null,
    },
  });
  // End of the stream without a final event: lost (the import may go on: reconnecting is
  // possible), except a 404 (the session no longer exists), which is a failure.
  const finish = (error: unknown) => {
    if (ctrl.signal.aborted) return;
    const httpError = error instanceof ApiError && error.status === 404 ? error : null;
    update(sessionId, (cur) =>
      isActive(cur) ? (httpError === null ? { status: 'lost' } : { status: 'failed', streamError: httpError }) : {},
    );
  };
  let started: Promise<void>;
  try {
    const onStreamEvent = (ev: ImportEvent) => {
      if (!ctrl.signal.aborted) onEvent(sessionId, ev);
    };
    started = streamImportEvents(sessionId, onStreamEvent, ctrl.signal);
  } catch (e) {
    started = Promise.reject(e instanceof Error ? e : new Error(String(e)));
  }
  started.then(
    () => {
      finish(null);
    },
    (e: unknown) => {
      finish(e);
    },
  );
}

/**
 * Asks the backend to stop; the stream then ends with `done` (state `incomplete`), or `failed`
 * with `cancelled` for a re-analysis (the session unchanged).
 */
export async function cancelTrackedImport(): Promise<void> {
  const cur = state.current;
  if (cur === null || cur.status !== 'running') return;
  const { sessionId } = cur;
  update(sessionId, () => ({ status: 'cancelling', cancelError: null }));
  try {
    await cancelImport(sessionId);
  } catch (e) {
    update(sessionId, (c) =>
      c.status === 'cancelling' ? { status: 'running', cancelError: e instanceof Error ? e : new Error(String(e)) } : {},
    );
  }
}

/** Forgets a finished import (the indicator disappears). Running imports are kept. */
export function clearTrackedImport(): void {
  if (isActive(state.current)) return;
  controller?.abort();
  controller = null;
  set({ current: null });
}

/** Opens the wizard: progress of the running import if any, else a new import of `kind`. */
export function openImportWizard(kind: PickKind): void {
  if (!isActive(state.current)) clearTrackedImport();
  set({ wizardOpen: true, wizardKind: kind, appendTo: null });
}

/**
 * Opens the wizard to add chunks to `target` (a folder by default; the first step offers a file
 * too). Shows the progress of the running import instead, if any.
 */
export function openAppendWizard(target: AppendTarget): void {
  if (!isActive(state.current)) clearTrackedImport();
  set({ wizardOpen: true, wizardKind: 'folder', appendTo: target });
}

export function reopenImportProgress(): void {
  set({ wizardOpen: true });
}

/** Closes the wizard; a running import goes on, a finished one is forgotten. */
export function closeImportWizard(): void {
  set({ wizardOpen: false, appendTo: null });
  if (state.current !== null && !isActive(state.current)) clearTrackedImport();
}

/** Test helper: back to the initial state. */
export function resetImportTracker(): void {
  controller?.abort();
  controller = null;
  state = { current: null, wizardOpen: false, wizardKind: 'folder', appendTo: null };
  listeners.forEach((l) => {
    l();
  });
}
