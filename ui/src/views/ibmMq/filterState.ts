// Filters of the IBM MQ lists set from the other blocks of the view.

import type { IbmMqSignalKind } from '../../api/types/IbmMqSignalKind';

/** Filters of the connection list set from the other blocks (signals, queue managers, messages). */
export interface ConnectionFilters {
  qmgr: { name: string; ip: string; port: number } | null;
  signal: IbmMqSignalKind | null;
  flow: { id: number; label: string } | null;
}

/** Filters of the message list set from the other blocks (queues). */
export interface MessageFilters {
  queue: { name: string; qmgr: string } | null;
  flow: { id: number; label: string } | null;
}

export const NO_CONNECTION_FILTERS: ConnectionFilters = {
  qmgr: null,
  signal: null,
  flow: null,
};

export const NO_MESSAGE_FILTERS: MessageFilters = { queue: null, flow: null };

/** `ip:port`, IPv6 in brackets. */
export function hostPort(ip: string, port: number): string {
  return ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`;
}
