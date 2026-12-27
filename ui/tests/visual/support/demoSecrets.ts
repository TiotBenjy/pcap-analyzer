/**
 * Secrets of the base demo traffic (fake fixture values: credentials showcase, FTP, HTTP, mail...),
 * which the Credentials and FTP captures must never show. A protocol view with its own showcase
 * declares its secrets in its capture file.
 */
export const DEMO_SECRETS = [
  's3cret-fixture',
  'demo-only',
  'basic-fixture',
  'proxy-fixture',
  'smtp-fixture',
  'login-fixture',
  'pop-fixture',
  'imap-fixture',
  'ldap-fixture',
  '::CONTOSO:',
  'Tr0ub4dor-fixture',
  'hunter2-fixture',
  'wrong-fixture',
  'admin123-fixture',
  'pa55-fixture',
  'demo-fixture',
  // P7.5 (netsift_fixtures::credentials::CHALLENGE_SECRETS and DIGEST_RESPONSE).
  'json-pw-fixture',
  'at-fixture-3c9e7a1b',
  'rt-fixture-8d2f4e6a',
  'lit pw-fixture',
  'a9f3c1e7b5d2f8a4c6e0b2d4f6a8c0e2',
  'rw-fixture',
  'd1e5f0a0b9c8d7e6f5a4b3c2d1e0f9a8',
  // P7.11 (netsift_fixtures::sip_oauth): opaque token, JWT signature, Keycloak password grant.
  'op4que-f1xture-t0ken-9d8c7b6a5f4e',
  'Zml4dHVyZS1zaWduYXR1cmUtbm90LXZhbGlk',
  'fixture-pass-1',
];
