// Typed client of the files of the exports folder (crates/netsift-api/src/export_files.rs,
// ADR-047): Save PCAP exports and reports, listed, downloaded (web) and deleted. Query hooks:
// exportFileQueries.ts.

import { apiGet, apiSendEmpty } from './client';
import type { ExportFileList } from './types/ExportFileList';

/** API prefix of the web build (`client.ts`). */
const WEB_BASE = '/api/v1';

const filePath = (name: string): `/${string}` => `/export-files/${encodeURIComponent(name)}`;

/** Files of the exports folder, newest first. */
export function listExportFiles(signal?: AbortSignal): Promise<ExportFileList> {
  return apiGet<ExportFileList>('/export-files', signal);
}

/** Deletes a file (refused while a job writes it, and by a read-only server). */
export function deleteExportFile(name: string): Promise<void> {
  return apiSendEmpty('DELETE', filePath(name));
}

/** Web mode only: same-origin URL of the file, downloaded as an attachment (never rendered). */
export function exportFileDownloadUrl(name: string): string {
  return `${WEB_BASE}${filePath(name)}`;
}

/** Problem types of a refused deletion. */
export const EXPORT_FILE_BUSY = 'urn:netsift:problem:export-file-busy';
export const EXPORT_FILE_LOCKED = 'urn:netsift:problem:export-file-locked';
