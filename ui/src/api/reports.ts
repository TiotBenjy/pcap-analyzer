// Typed client of the report routes (crates/netsift-api/src/reports.rs, ADR-045). Query hooks:
// reportQueries.ts. Delivery reuses the Save PCAP helpers: desktop opens the file or the exports
// folder with the opener plugin (scope: the exports folder), the web build downloads the file.

import { apiGet, apiSend } from './client';
import { openExportFolder } from './exports';
import type { ReportJob } from './types/ReportJob';
import type { ReportRequest } from './types/ReportRequest';

/** API prefix of the web build (`client.ts`). */
const WEB_BASE = '/api/v1';

const sessionPath = (id: string): `/${string}` => `/sessions/${encodeURIComponent(id)}`;
const jobPath = (id: string): `/${string}` => `/reports/${encodeURIComponent(id)}`;

/** Starts a report; the server checks the session and the range first. */
export function startReport(sessionId: string, request: ReportRequest): Promise<ReportJob> {
  return apiSend<ReportJob>('POST', `${sessionPath(sessionId)}/reports`, request);
}

/** Reports of a session known to the server, newest first. */
export function listReports(sessionId: string, signal?: AbortSignal): Promise<ReportJob[]> {
  return apiGet<ReportJob[]>(`${sessionPath(sessionId)}/reports`, signal);
}

/** Asks a running report to stop (nothing is written). */
export function cancelReport(jobId: string): Promise<ReportJob> {
  return apiSend<ReportJob>('POST', `${jobPath(jobId)}/cancel`);
}

/** Web mode only: same-origin URL of the file, downloaded as an attachment (never rendered). */
export function reportFileUrl(jobId: string): string {
  return `${WEB_BASE}${jobPath(jobId)}/file`;
}

/**
 * Desktop: opens the report with the default application of the system (a browser), never in the
 * webview. Same opener command and scope as the exports folder.
 */
export function openReportFile(path: string): Promise<void> {
  return openExportFolder(path);
}

/** Problem type of the 409 returned when two reports already run. */
export const TOO_MANY_REPORTS = 'urn:netsift:problem:too-many-reports';
