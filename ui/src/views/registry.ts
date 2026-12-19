// REGISTRATION POINT (ADR-035): one line per view, sorted by id. Each view declares its sidebar entry,
// route, time range participation and strings in `<folder>/<id>.view.ts` and `<id>.i18n.ts`;
// src/app/nav.ts, src/app/router.ts and src/i18n/views.ts collect them from here.
export * as arp from './arp/arp.view';
export * as captures from './sessions/captures.view';
export * as connections from './connections/connections.view';
export * as credentials from './credentials/credentials.view';
export * as dns from './dns/dns.view';
export * as documents from './documents/documents.view';
export * as ethernet from './ethernet/ethernet.view';
export * as ftp from './ftp/ftp.view';
export * as hosts from './hosts/hosts.view';
export * as http from './http/http.view';
export * as httpHeaders from './http/httpHeaders.view';
export * as ibmMq from './ibmMq/ibmMq.view';
export * as mqtt from './mqtt/mqtt.view';
export * as network from './network/network.view';
export * as openPorts from './openPorts/openPorts.view';
export * as overview from './overview/overview.view';
export * as pictures from './pictures/pictures.view';
export * as reports from './reports/reports.view';
export * as servers from './servers/servers.view';
export * as sip from './sip/sip.view';
export * as smb from './smb/smb.view';
export * as sources from './sessions/sources.view';
export * as ssdp from './ssdp/ssdp.view';
export * as telnet from './telnet/telnet.view';
export * as tls from './tls/tls.view';
export * as wifi from './wifi/wifi.view';
