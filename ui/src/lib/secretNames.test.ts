import { describe, expect, it } from 'vitest';
import { isSecretHeaderName, isSecretName } from './secretNames';

describe('secret names', () => {
  it('flags passwords, tokens and keys, as the backend does', () => {
    for (const name of [
      'password',
      'user[password]',
      'pwd',
      'userPwd',
      'loginPwd',
      'adminPass',
      'mypass',
      'pswd',
      'new_pass',
      'pass1',
      'access_token',
      'api_key',
      'X-Amz-Signature',
      'PHPSESSID',
      'code',
      'Kennwort',
      'contraseña',
    ]) {
      expect(isSecretName(name), name).toBe(true);
    }
    for (const name of ['q', 'user', 'username', 'passenger', 'compass', 'bypass', 'keyword', 'country_code', 'sort_key']) {
      expect(isSecretName(name), name).toBe(false);
    }
  });

  it('leaves the descriptions of a token visible', () => {
    for (const name of ['token_type', 'Token-Type', 'expires_in', 'scope']) expect(isSecretName(name), name).toBe(false);
    for (const name of ['access_token', 'refresh_token', 'id_token']) expect(isSecretName(name), name).toBe(true);
  });

  it('reads a trailing key word as a secret header', () => {
    expect(isSecretHeaderName('Ocp-Apim-Subscription-Key')).toBe(true);
    expect(isSecretHeaderName('Sec-WebSocket-Key')).toBe(false);
    expect(isSecretHeaderName('Keep-Alive')).toBe(false);
  });
});
