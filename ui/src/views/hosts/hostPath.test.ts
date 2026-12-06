import { describe, expect, it } from 'vitest';
import { decodedAddress, hostPath } from './hostPath';

describe('host paths', () => {
  it('writes the address as it is and reads it back, or nothing when malformed', () => {
    expect(hostPath('01JC0FFEE0000000000000000A', '2001:db8::1')).toBe('/sessions/01JC0FFEE0000000000000000A/hosts/2001:db8::1');
    expect(hostPath('01JC0FFEE0000000000000000A', '10.0.0.1/../x')).toBe('/sessions/01JC0FFEE0000000000000000A/hosts/10.0.0.1..');
    expect(decodedAddress('2001%3Adb8%3A%3A1')).toBe('2001:db8::1');
    expect(decodedAddress('%E0%A4%A')).toBeNull();
  });
});
