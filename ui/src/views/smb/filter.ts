import type { Endpoint } from '../../api/types/Endpoint';
import type { SmbAnnounceInfo } from '../../api/types/SmbAnnounceInfo';
import type { SmbAuthInfo } from '../../api/types/SmbAuthInfo';

/** Case-insensitive form of a text for the search (Unicode lower case, not only ASCII). */
const fold = (s: string) => s.toLowerCase();

const endpointTexts = (e: Endpoint) => [e.ip, ...e.names];

/** Texts of a host announcement that the search reads (shown in the table or its tooltips). */
function announceTexts(a: SmbAnnounceInfo): string[] {
  return [a.server_name, ...endpointTexts(a.source), a.dst_name, a.os_label, a.os_version, a.comment];
}

/** Texts of an authentication that the search reads. */
function authTexts(s: SmbAuthInfo): string[] {
  return [
    ...endpointTexts(s.client),
    ...endpointTexts(s.server),
    s.dialect ?? '',
    s.domain ?? '',
    s.account ?? '',
    s.workstation ?? '',
  ];
}

function filterBy<T>(items: T[], search: string, texts: (item: T) => string[]): T[] {
  const needle = fold(search.trim());
  if (needle === '') return items;
  return items.filter((item) => texts(item).some((t) => fold(t).includes(needle)));
}

/**
 * The host announcements or authentications whose name, address, OS, comment, domain or account
 * contain the search. The lists are bounded by the server (`truncated`): filtered in the page.
 */
export const filterAnnounces = (items: SmbAnnounceInfo[], search: string) => filterBy(items, search, announceTexts);
export const filterAuth = (items: SmbAuthInfo[], search: string) => filterBy(items, search, authTexts);
