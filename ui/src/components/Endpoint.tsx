import { type ReactNode, useContext, useLayoutEffect, useRef, useState } from 'react';
import type { Endpoint as EndpointInfo } from '../api/types/Endpoint';
import { cn } from '../lib/cn';
import { visibleText } from '../lib/visibleText';
import { CaptureText } from './CaptureText';
import { CopyButton } from './CopyButton';
import { endpointAddress, endpointHost, endpointTitle, toEndpoint } from './endpointText';
import { Flag } from './Flag';
import { HostLinkContext } from './hostLink';

/**
 * What an endpoint shows:
 * - `name`: the first resolved name, else the address (default);
 * - `address`: always the address (names in the tooltip);
 * - `both`: the address, then the first name in grey on the same line;
 * - `stacked`: the name, and the address below it when there is a name.
 */
/** Ancestors that make an address plain text (no button inside them). */
const INTERACTIVE = 'button, a[href], summary, [role="button"], [role="link"], [role="option"], [role="tab"]';

export type EndpointShow = 'name' | 'address' | 'both' | 'stacked';

interface EndpointProps {
  /** `Endpoint` DTO of the API, or a bare IP for rows that carry only the address. */
  endpoint: EndpointInfo | string;
  /** Optional port, appended as `ip:port` (`[ip]:port` for IPv6), in grey. */
  port?: number | null;
  show?: EndpointShow;
  /** Adds a copy button for `ip[:port]` (detail panels; tables stay compact). */
  copy?: boolean;
  /**
   * `false`: never a link to the host page, even under a `HostLinkContext` (an address inside an
   * element that is already interactive, or the page of that very host). Default: linked.
   */
  link?: boolean;
  className?: string;
}

/**
 * The only rendering of a host address in the UI (docs/specs/README.md): country flag, address
 * in mono with the port in grey, or the resolved name; truncated, with the full description
 * (address, names, country) on hover. The address becomes a link to the host page when a
 * `HostLinkContext` is provided (P5.12), unless `link={false}` or under `NoHostLink`.
 */
export function Endpoint({ endpoint, port, show = 'name', copy = false, link: linked = true, className }: EndpointProps) {
  const context = useContext(HostLinkContext);
  const root = useRef<HTMLSpanElement>(null);
  // Safety net of the mode without link: an address rendered inside an element that is already
  // interactive (a button, a link) stays text, found before the first paint. The shared
  // components with clickable rows say it themselves (`NoHostLink`), without this extra render.
  const [nested, setNested] = useState<boolean | null>(null);
  const wanted = linked && context !== null;
  useLayoutEffect(() => {
    if (!wanted) return;
    setNested((root.current?.parentElement?.closest(INTERACTIVE) ?? null) !== null);
  }, [wanted]);
  const link = wanted && nested === false ? context : null;
  const e = toEndpoint(endpoint);
  const name = e.names[0];
  const address = endpointAddress(e, port);
  // Names come from the capture (DNS, NBNS, DHCP): invisible characters shown (ADR-048).
  const title = visibleText(endpointTitle(e, port));
  const named = name !== undefined && (show === 'name' || show === 'stacked');

  const addressText = (
    <>
      {endpointHost(e, port)}
      {port != null && <span className="text-muted">:{port}</span>}
    </>
  );
  const text = (content: ReactNode, mono: boolean, extra?: string) => (
    <span data-testid="truncatable" title={title} className={cn('min-w-0 truncate', mono && 'font-mono', extra)}>
      {content}
    </span>
  );
  let main = named ? text(<CaptureText value={name} />, false) : text(addressText, true);
  if (link !== null) {
    main = (
      <button
        type="button"
        aria-label={link.label(e.ip)}
        onClick={(ev) => {
          ev.stopPropagation();
          link.open(e.ip);
        }}
        className="flex min-w-0 text-left hover:text-accent hover:underline"
      >
        {main}
      </button>
    );
  }

  const head = (
    <span className="inline-flex max-w-full min-w-0 items-center gap-1.5">
      {e.country !== null && <Flag country={e.country} />}
      {main}
      {show === 'both' && name !== undefined && (
        <span data-testid="truncatable" title={visibleText(name)} className="min-w-0 shrink-[2] truncate text-meta text-muted">
          <CaptureText value={name} />
        </span>
      )}
    </span>
  );
  return (
    <span ref={root} className={cn('inline-flex max-w-full min-w-0 items-center gap-1 align-middle', className)}>
      {show === 'stacked' && named ? (
        <span className="flex min-w-0 flex-col">
          {head}
          {text(address, true, 'text-meta text-muted')}
        </span>
      ) : (
        head
      )}
      {copy && <CopyButton value={address} name={address} />}
    </span>
  );
}
