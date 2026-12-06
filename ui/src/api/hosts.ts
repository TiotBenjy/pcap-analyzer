// Typed client of the Hosts routes (query hooks: hostQueries.ts). Each section of the host page has
// its route in the crate of its group (ADR-043): crates/netsift-api-traffic/src/hosts.rs (list,
// summary, timeline, peers, services), netsift-api-web, -local, -files and -messaging (`hosts.rs`),
// and the credentials of a host (`/credentials?host=`).

import { withRange, type TimeRange } from '../lib/timeRange';
import { apiGet } from './client';
import type { AddressCategory } from './types/AddressCategory';
import type { CredentialInfo } from './types/CredentialInfo';
import type { HostFiles } from './types/HostFiles';
import type { HostItem } from './types/HostItem';
import type { HostListSort } from './types/HostListSort';
import type { HostListStats } from './types/HostListStats';
import type { HostLocal } from './types/HostLocal';
import type { HostMessaging } from './types/HostMessaging';
import type { HostPeers } from './types/HostPeers';
import type { HostServices } from './types/HostServices';
import type { HostSummary } from './types/HostSummary';
import type { HostTimeline } from './types/HostTimeline';
import type { HostWeb } from './types/HostWeb';
import type { Page } from './types/Page';

export interface HostListParams {
  q?: string;
  categories?: readonly AddressCategory[];
  /** ISO code, or `none` for the hosts without country. */
  country?: string;
  sort: HostListSort;
}

const hostsPath = (id: string): `/${string}` => `/sessions/${encodeURIComponent(id)}/hosts`;
const hostPath = (id: string, ip: string): `/${string}` => `${hostsPath(id)}/${encodeURIComponent(ip)}`;

/** Query string of `/hosts`; default values are left out. */
export function hostListQuery(p: HostListParams, cursor: string | null): string {
  const q = new URLSearchParams();
  if (p.q !== undefined && p.q !== '') q.set('q', p.q);
  if (p.categories !== undefined) q.set('category', p.categories.join(','));
  if (p.country !== undefined && p.country !== '') q.set('country', p.country);
  if (p.sort !== 'bytes') q.set('sort', p.sort);
  q.set('limit', '100');
  if (cursor !== null) q.set('cursor', cursor);
  return `?${q.toString()}`;
}

export function listHosts(id: string, p: HostListParams, cursor: string | null, signal?: AbortSignal, range: TimeRange | null = null): Promise<Page<HostItem>> {
  return apiGet(withRange(`${hostsPath(id)}${hostListQuery(p, cursor)}`, range), signal);
}

export function getHostListStats(id: string, signal?: AbortSignal, range: TimeRange | null = null): Promise<HostListStats> {
  return apiGet(withRange(`${hostsPath(id)}/stats`, range), signal);
}

export function getHostSummary(id: string, ip: string, signal?: AbortSignal, range: TimeRange | null = null): Promise<HostSummary> {
  return apiGet(withRange(hostPath(id, ip), range), signal);
}

export function getHostTimeline(id: string, ip: string, signal?: AbortSignal, range: TimeRange | null = null): Promise<HostTimeline> {
  return apiGet(withRange(`${hostPath(id, ip)}/timeline`, range), signal);
}

export function getHostPeers(id: string, ip: string, signal?: AbortSignal, range: TimeRange | null = null): Promise<HostPeers> {
  return apiGet(withRange(`${hostPath(id, ip)}/peers?limit=20`, range), signal);
}

export function getHostServices(id: string, ip: string, signal?: AbortSignal, range: TimeRange | null = null): Promise<HostServices> {
  return apiGet(withRange(`${hostPath(id, ip)}/services`, range), signal);
}

export function getHostWeb(id: string, ip: string, signal?: AbortSignal, range: TimeRange | null = null): Promise<HostWeb> {
  return apiGet(withRange(`${hostPath(id, ip)}/web`, range), signal);
}

export function getHostLocal(id: string, ip: string, signal?: AbortSignal, range: TimeRange | null = null): Promise<HostLocal> {
  return apiGet(withRange(`${hostPath(id, ip)}/local`, range), signal);
}

export function getHostFiles(id: string, ip: string, signal?: AbortSignal, range: TimeRange | null = null): Promise<HostFiles> {
  return apiGet(withRange(`${hostPath(id, ip)}/files`, range), signal);
}

export function getHostMessaging(id: string, ip: string, signal?: AbortSignal, range: TimeRange | null = null): Promise<HostMessaging> {
  return apiGet(withRange(`${hostPath(id, ip)}/messaging`, range), signal);
}

/** Credentials whose client or server is the host (no secret, ADR-019). */
export function getHostCredentials(id: string, ip: string, signal?: AbortSignal, range: TimeRange | null = null): Promise<Page<CredentialInfo>> {
  const q = new URLSearchParams({ host: ip, limit: '10' });
  return apiGet(withRange(`/sessions/${encodeURIComponent(id)}/credentials?${q.toString()}`, range), signal);
}
