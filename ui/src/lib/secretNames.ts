/**
 * Names that hold a secret (header, parameter or field names), the same rule as the backend's
 * `netsift_analyze_core::credential::uri::is_sensitive_param`, plus a trailing `key` word for
 * headers (`X-Goog-Api-Key`, `Ocp-Apim-Subscription-Key`). Values under such a name are masked
 * by default in the UI.
 */

/** Whole names that hold a secret. */
const SECRET_NAMES = new Set([
  'access_key',
  'accesskey',
  'auth',
  'authorization',
  'code',
  'key',
  'private_key',
  'sid',
  'sig',
  'ticket',
]);

/** Names that describe a token without holding one (OAuth 2.0 token responses), `-` read as `_`. */
const NOT_SECRET_NAMES = new Set(['expires_in', 'scope', 'token_type']);

/** Words that name a password or a one-time code. */
const SECRET_WORDS = new Set([
  'newpass',
  'newpwd',
  'oldpass',
  'oldpwd',
  'otp',
  'pass',
  'passcode',
  'pin',
  'pincode',
  'psw',
  'pswd',
  'pw',
  'pwd',
  'pword',
  'userpass',
]);

/** Words ending in `pass` or `pwd` that name no password. */
const NOT_PASSWORDS = new Set(['bypass', 'compass', 'encompass', 'impass', 'overpass', 'surpass', 'trespass', 'underpass']);

/** Fragments found anywhere in a secret name (lower case). */
const SECRET_PARTS = [
  'adgangskode',
  'api-key',
  'api_key',
  'apikey',
  'contrasena',
  'contraseña',
  'credential',
  'haslo',
  'hasło',
  'heslo',
  'jwt',
  'kennwort',
  'lösenord',
  'losenord',
  'mot-de-passe',
  'mot_de_passe',
  'motdepasse',
  'passcode',
  'passord',
  'passphrase',
  'passwd',
  'passwort',
  'password',
  'pincode',
  'salasana',
  'secret',
  'senha',
  'sessid',
  'session',
  'signature',
  'sifre',
  'şifre',
  'token',
  'wachtwoord',
  'пароль',
];

/** Words of a name in lower case, split at non-alphanumerics and at lower-to-upper changes, trailing digits removed. */
function words(name: string): string[] {
  return name
    .replace(/(\p{Ll})(\p{Lu})/gu, '$1 $2')
    .split(/[^\p{L}\p{N}]+/u)
    .map((w) => w.toLowerCase().replace(/\d+$/, ''))
    .filter((w) => w.length > 0);
}

/** True when a value named `name` holds a secret (case-insensitive). */
export function isSecretName(name: string): boolean {
  const trimmed = name.trim();
  const lower = trimmed.toLowerCase();
  if (NOT_SECRET_NAMES.has(lower.replaceAll('-', '_'))) return false;
  if (SECRET_NAMES.has(lower) || SECRET_PARTS.some((p) => lower.includes(p))) return true;
  const ws = words(trimmed);
  return ws.some(
    (w) =>
      SECRET_WORDS.has(w) ||
      ((w.endsWith('pass') || w.endsWith('pwd') || w.endsWith('pswd')) && !NOT_PASSWORDS.has(w)),
  );
}

/** True for a header whose value holds a secret: a secret name, or a name whose last word is `key`. */
export function isSecretHeaderName(name: string): boolean {
  const lower = name.trim().toLowerCase();
  // Nonces of the WebSocket handshake, not secrets.
  if (lower.startsWith('sec-websocket-')) return false;
  return isSecretName(name) || words(name).at(-1) === 'key';
}
