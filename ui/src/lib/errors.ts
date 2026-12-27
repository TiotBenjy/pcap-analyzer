import type { TFunction } from 'i18next';
import { ApiError } from '../api/client';

export interface DescribedError {
  /** Translated, user-facing sentence. */
  message: string;
  /** Raw backend or runtime message, shown only as a secondary detail. */
  detail: string | null;
}

/** Problem types of the backend (`netsift-api-core/src/error.rs`). */
export const PROBLEM = {
  readOnly: 'urn:netsift:problem:read-only',
  forbidden: 'urn:netsift:problem:forbidden',
  tooManyImports: 'urn:netsift:problem:too-many-imports',
  tooManyExports: 'urn:netsift:problem:too-many-exports',
  exportSourceMissing: 'urn:netsift:problem:export-source-missing',
  exportSourceModified: 'urn:netsift:problem:export-source-modified',
  sessionTooNew: 'urn:netsift:problem:session-too-new',
  sessionUpgradeFailed: 'urn:netsift:problem:session-upgrade-failed',
  sessionUpgradeNeeded: 'urn:netsift:problem:session-upgrade-needed',
  sessionBusy: 'urn:netsift:problem:session-busy',
  reanalyzeRunning: 'urn:netsift:problem:reanalyze-running',
  internal: 'urn:netsift:problem:internal',
} as const;

/** Message of a session version problem type, `null` for any other type. */
function versionProblem(t: TFunction, kind: string): string | null {
  if (kind === PROBLEM.sessionTooNew) return t('errors.sessionTooNew');
  if (kind === PROBLEM.sessionUpgradeFailed) return t('errors.sessionUpgradeFailed');
  if (kind === PROBLEM.sessionUpgradeNeeded) return t('errors.sessionUpgradeNeeded');
  if (kind === PROBLEM.sessionBusy) return t('errors.sessionBusy');
  return null;
}

/**
 * Message of a session that this version cannot open as is (created by a newer version, upgrade
 * failed, needed on a read-only server, or running elsewhere), `null` for any other error. Views with their own error text use it to tell these apart.
 */
export function sessionVersionMessage(t: TFunction, error: unknown): string | null {
  return error instanceof ApiError ? versionProblem(t, error.kind) : null;
}

/**
 * Message of `SessionSummary.problem`: the reason a finished session cannot be read by this
 * server (any other type: unreadable, details in the log), `null` without problem.
 */
export function sessionProblemMessage(t: TFunction, problem: string | null | undefined): string | null {
  if (problem === undefined || problem === null) return null;
  return versionProblem(t, problem) ?? t('errors.sessionUnreadable');
}

/**
 * Translates the common client errors by HTTP status and problem type; the raw message becomes
 * a detail.
 */
export function describeError(t: TFunction, error: unknown): DescribedError {
  const raw = error instanceof Error ? error.message : typeof error === 'string' ? error : null;
  const detail = raw === null || raw.trim() === '' ? null : raw;
  if (!(error instanceof ApiError)) return { message: t('errors.generic'), detail };
  const version = sessionVersionMessage(t, error);
  if (version !== null) return { message: version, detail: null };
  switch (error.status) {
    case 0:
      return { message: t('errors.network'), detail: null };
    case 400:
      return { message: t('errors.badRequest'), detail };
    case 401:
      return { message: t('errors.unauthorized'), detail: null };
    case 403:
      if (error.kind === PROBLEM.readOnly) return { message: t('errors.readOnly'), detail: null };
      // `forbidden` is also used for refused cross-site requests, which the UI never sends.
      if (error.kind === PROBLEM.forbidden && !/cross-site/i.test(raw ?? '')) {
        return { message: t('errors.outsideRoots'), detail };
      }
      return { message: t('errors.forbidden'), detail };
    case 404:
      return { message: t('errors.notFound'), detail };
    case 409:
      if (error.kind === PROBLEM.tooManyImports) return { message: t('errors.tooManyImports'), detail: null };
      if (error.kind === PROBLEM.tooManyExports) return { message: t('errors.tooManyExports'), detail: null };
      if (error.kind === PROBLEM.reanalyzeRunning) return { message: t('errors.reanalyzeRunning'), detail: null };
      if (error.kind === PROBLEM.exportSourceMissing) return { message: t('errors.exportSourceMissing'), detail };
      if (error.kind === PROBLEM.exportSourceModified) return { message: t('errors.exportSourceModified'), detail };
      return { message: t('errors.conflict'), detail };
    case 500:
      if (error.kind === PROBLEM.internal) return { message: t('errors.internal'), detail: null };
      return { message: t('errors.generic'), detail };
    default:
      return { message: t('errors.generic'), detail };
  }
}
