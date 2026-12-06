import { sessionPath } from '../../app/session';

/**
 * Path of the page of host `ip` in a session (`/sessions/<id>/hosts/<ip>`). An address is digits,
 * letters `a-f`, dots and colons only (canonical text of the API): valid in a path as it is.
 */
export function hostPath(sessionId: string, ip: string): string {
  return sessionPath(sessionId, `/hosts/${ip.replace(/[^0-9a-fA-F.:]/g, '')}`);
}

/** Path of the list of the hosts of a session. */
export function hostsPath(sessionId: string): string {
  return sessionPath(sessionId, '/hosts');
}

/** The address of a host path parameter, or `null` when it is not valid percent-encoding. */
export function decodedAddress(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}
