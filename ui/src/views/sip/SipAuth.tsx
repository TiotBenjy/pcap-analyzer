// Authentication of a SIP dialog or message (docs/specs/sip.md, RFC 8898): scheme, OAuth 2.0 /
// OIDC provider, claims of a bearer token (never the token, a secret served only by the
// Credentials view), Bearer challenge, and the exchanges with the provider seen in the capture.

import type { TFunction } from 'i18next';
import { type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import type { SipBearerChallengeInfo } from '../../api/types/SipBearerChallengeInfo';
import type { SipBearerTokenInfo } from '../../api/types/SipBearerTokenInfo';
import type { SipDialogAuth } from '../../api/types/SipDialogAuth';
import type { SipProviderLinkInfo } from '../../api/types/SipProviderLinkInfo';
import type { SipTokenClaimsInfo } from '../../api/types/SipTokenClaimsInfo';
import { Badge } from '../../components/Badge';
import { CaptureText } from '../../components/CaptureText';
import { Endpoint } from '../../components/Endpoint';
import { Timestamp } from '../../components/Timestamp';
import { formatCount } from '../../lib/format';
import { visibleText } from '../../lib/visibleText';

/** Schemes named by the view; any other one is shown as sent. */
const KNOWN_SCHEMES = ['digest', 'bearer'] as const;
type KnownScheme = (typeof KNOWN_SCHEMES)[number];

/** OIDC endpoints named by the API (`SipProviderLinkInfo.endpoint`). */
const ENDPOINTS = ['discovery', 'token', 'authorization', 'certs', 'userinfo', 'logout', 'introspect', 'oidc'] as const;
type OidcEndpoint = (typeof ENDPOINTS)[number];

/** Claims shown as text (the times are shown as timestamps). */
type ClaimKey = 'iss' | 'aud' | 'azp' | 'preferred_username' | 'sub' | 'scope' | 'alg';
type ChallengeKey = 'realm' | 'scope' | 'authz_server' | 'error' | 'error_description';

function isKnown<T extends string>(list: readonly T[], v: string): v is T {
  return (list as readonly string[]).includes(v);
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-0.5 sm:flex-row sm:items-baseline sm:gap-3">
      <dt className="shrink-0 text-meta text-muted sm:w-40">{label}</dt>
      <dd className="min-w-0 flex-1">{children}</dd>
    </div>
  );
}

/** One line of capture text, truncated, full text on hover. */
function Line({ value, mono = false }: { value: string; mono?: boolean }) {
  return (
    <span data-testid="truncatable" title={visibleText(value)} className={`block min-w-0 truncate text-meta ${mono ? 'font-mono' : ''}`}>
      <CaptureText value={value} />
    </span>
  );
}

/**
 * Name of a scheme: `Digest`, `Bearer (OAuth 2.0)` (`Bearer` when `short`, for the schemes a
 * challenge asks for), or the scheme as sent.
 */
export function SchemeLabel({ scheme, short = false }: { scheme: string | null; short?: boolean }) {
  const { t } = useTranslation();
  if (scheme === null) return <span className="text-meta text-muted">{t('views.sip.auth.schemes.none')}</span>;
  const lc = scheme.toLowerCase();
  if (isKnown<KnownScheme>(KNOWN_SCHEMES, lc))
    return <Badge>{short ? t(`views.sip.auth.schemeNames.${lc}`) : t(`views.sip.auth.schemes.${lc}`)}</Badge>;
  return (
    <Badge>
      <CaptureText value={scheme} />
    </Badge>
  );
}

/** Schemes asked for by challenges, by name. */
export function SchemeList({ schemes }: { schemes: readonly string[] }) {
  return (
    <span className="flex min-w-0 flex-wrap items-center gap-1.5">
      {schemes.map((scheme) => (
        <SchemeLabel key={scheme} scheme={scheme} short />
      ))}
    </span>
  );
}

/** A nested list of fields (claims, challenge parameters): set off by a rule at every width. */
const NESTED = 'flex min-w-0 flex-col gap-1 border-l border-line pl-3';

/** A time in a nested list, at the size of the other values. */
function TimeValue({ us }: { us: number }) {
  return (
    <span className="block text-meta">
      <Timestamp us={us} withDate />
    </span>
  );
}

/** Format and length of a bearer token, never its value. */
function tokenText(t: TFunction, token: SipBearerTokenInfo): string {
  const length = formatCount(token.length);
  const text = token.jwt ? t('views.sip.auth.tokenJwt', { length }) : t('views.sip.auth.tokenOpaque', { length });
  return token.cut ? `${text}, ${t('views.sip.auth.tokenCut')}` : text;
}

/** Claims of a JWT: what they say, marked as not verified. */
function Claims({ claims }: { claims: SipTokenClaimsInfo }) {
  const { t } = useTranslation();
  const text: [ClaimKey, string | null][] = [
    ['iss', claims.iss],
    ['aud', claims.aud.length === 0 ? null : claims.aud.join(', ')],
    ['azp', claims.azp],
    ['preferred_username', claims.preferred_username],
    ['sub', claims.sub],
    ['scope', claims.scope],
    ['alg', claims.alg],
  ];
  return (
    <div data-testid="sip-claims" className="flex min-w-0 flex-col gap-1">
      <p className="text-meta text-muted">{t('views.sip.auth.unverified')}</p>
      <dl className={NESTED}>
        {text.map(([key, value]) =>
          value === null ? null : (
            <Row key={key} label={t(`views.sip.auth.claim.${key}`)}>
              <Line value={value} mono={key !== 'scope'} />
            </Row>
          ),
        )}
        {claims.iat_us !== null && (
          <Row label={t('views.sip.auth.claim.iat')}>
            <TimeValue us={claims.iat_us} />
          </Row>
        )}
        {claims.exp_us !== null && (
          <Row label={t('views.sip.auth.claim.exp')}>
            <TimeValue us={claims.exp_us} />
          </Row>
        )}
      </dl>
    </div>
  );
}

/** Bearer token of a request: header, format and length, unverified claims. */
export function TokenField({ token }: { token: SipBearerTokenInfo }) {
  const { t } = useTranslation();
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <span className="text-meta">
        <span className="font-mono">{token.header}</span>
        {', '}
        {tokenText(t, token)}
      </span>
      {token.claims !== null && <Claims claims={token.claims} />}
    </div>
  );
}

/** Parameters of a Bearer challenge. */
export function ChallengeField({ challenge }: { challenge: SipBearerChallengeInfo }) {
  const { t } = useTranslation();
  const rows: [ChallengeKey, string | null][] = [
    ['realm', challenge.realm],
    ['scope', challenge.scope],
    ['authz_server', challenge.authz_server],
    ['error', challenge.error],
    ['error_description', challenge.error_description],
  ];
  const shown = rows.filter((r): r is [ChallengeKey, string] => r[1] !== null);
  if (shown.length === 0) return <span className="text-meta text-muted">{t('views.sip.auth.challengeEmpty')}</span>;
  return (
    <dl className={NESTED}>
      {shown.map(([key, value]) => (
        <Row key={key} label={t(`views.sip.auth.challengeField.${key}`)}>
          <Line value={value} mono={key === 'authz_server'} />
        </Row>
      ))}
    </dl>
  );
}

/** What an exchange was: the request of an HTTP transaction, the server name of a TLS session. */
function linkText(t: TFunction, l: SipProviderLinkInfo): string {
  if (l.kind === 'tls') return t('views.sip.auth.linkTls', { sni: l.sni ?? '-' });
  return [l.method, l.path].filter((x) => x !== null).join(' ');
}

/** HTTP transactions in clear and TLS sessions with the provider, around the dialog. */
function ProviderLinks({ links }: { links: readonly SipProviderLinkInfo[] }) {
  const { t } = useTranslation();
  if (links.length === 0) return <p className="text-meta text-muted">{t('views.sip.auth.linksNone')}</p>;
  return (
    <ul aria-label={t('views.sip.auth.linksLabel')} data-testid="sip-provider-links" className="flex min-w-0 flex-col gap-1.5">
      {links.map((l) => (
        <li
          key={`${l.kind}-${l.flow_id}-${l.ts_us}`}
          className="flex min-w-0 flex-col gap-1 rounded-md border border-line px-3 py-2 lg:flex-row lg:items-center lg:gap-4"
        >
          <span className="flex min-w-0 items-center gap-2">
            <Badge>{t(`views.sip.auth.kind.${l.kind}`)}</Badge>
            {l.endpoint !== null && isKnown<OidcEndpoint>(ENDPOINTS, l.endpoint) && (
              <Badge>{t(`views.sip.auth.endpoints.${l.endpoint}`)}</Badge>
            )}
            <span className="min-w-0">
              <Line value={linkText(t, l)} mono={l.kind === 'http'} />
            </span>
            {l.status !== null && (
              <span className="num shrink-0 font-mono text-meta" data-testid="sip-provider-status">
                {l.status}
              </span>
            )}
          </span>
          <span className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 text-meta text-muted lg:ml-auto">
            <Endpoint endpoint={l.server_ip} port={l.server_port} show="address" className="text-meta" />
            {!l.same_client && (
              <span className="flex min-w-0 items-center gap-1">
                {t('views.sip.auth.otherClient')}
                <Endpoint endpoint={l.client_ip} show="address" className="text-meta" />
              </span>
            )}
            <span className="num">{t('views.sip.auth.flow', { id: l.flow_id })}</span>
            <Timestamp us={l.ts_us} withDate className="text-meta" />
          </span>
        </li>
      ))}
    </ul>
  );
}

/** Authentication fields of a dialog detail (inside its `<dl>`), then the provider exchanges. */
export function DialogAuthFields({ auth, challenged }: { auth: SipDialogAuth; challenged: boolean }) {
  const { t } = useTranslation();
  const offered = auth.challenge_schemes;
  if (auth.scheme === null && !challenged && auth.provider === null) return null;
  return (
    <>
      <Row label={t('views.sip.auth.scheme')}>
        <span className="flex min-w-0 flex-wrap items-center gap-2">
          <SchemeLabel scheme={auth.scheme} />
          {offered.length > 0 && (
            <span className="flex min-w-0 flex-wrap items-center gap-1.5 text-meta text-muted">
              {t('views.sip.auth.offered')}
              <SchemeList schemes={offered} />
            </span>
          )}
        </span>
      </Row>
      {auth.provider !== null && (
        <Row label={t('views.sip.auth.provider')}>
          <Line value={auth.provider} mono />
        </Row>
      )}
      {auth.token !== null && (
        <Row label={t('views.sip.auth.token')}>
          <TokenField token={auth.token} />
        </Row>
      )}
      {auth.challenge !== null && (
        <Row label={t('views.sip.auth.challenge')}>
          <ChallengeField challenge={auth.challenge} />
        </Row>
      )}
    </>
  );
}

/** Exchanges with the provider of a dialog (absent without a provider). */
export function ProviderSection({ auth }: { auth: SipDialogAuth }) {
  const { t } = useTranslation();
  if (auth.provider === null) return null;
  return (
    <section className="flex min-w-0 flex-col gap-1.5">
      <h4 className="text-meta font-medium">{t('views.sip.auth.links')}</h4>
      <ProviderLinks links={auth.provider_links} />
    </section>
  );
}
