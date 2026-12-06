import { getRouteApi, useParams } from '@tanstack/react-router';
import { HostList } from './HostList';
import { HostPage } from './HostPage';

const route = getRouteApi('/sessions/$sessionId');

/**
 * Hosts view (docs/specs/hosts.md): the list of the hosts (`/hosts`), or the page of one host
 * (`/hosts/$ip`, a `subPaths` route of the manifest served by this module).
 */
export default function HostsView() {
  const { sessionId } = route.useParams();
  const { ip } = useParams({ strict: false }) as { ip?: string };
  if (ip === undefined || ip === '') return <HostList sessionId={sessionId} />;
  return <HostPage key={ip} sessionId={sessionId} ip={decodeURIComponent(ip)} />;
}
