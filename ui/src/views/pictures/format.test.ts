import { expect, it } from 'vitest';
import { dimensions, displayName, typeLabel } from './format';

const base = { uri: null, host: null, file_name: 'object-0123456789ab.png' };

it('names an image after its URL, raw (shown by CaptureText)', () => {
  expect(displayName({ ...base, uri: '/a/b/photo%20one.jpg?x=1#f' })).toBe('photo one.jpg');
  expect(displayName({ ...base, uri: '/', host: 'cdn.test' })).toBe('cdn.test');
  expect(displayName({ ...base, uri: '/%E0%A4%A' })).toBe('%E0%A4%A');
  // A right-to-left override hiding the real extension stays in the value: the display marks it.
  expect(displayName({ ...base, uri: '/invoice\u202egnp.exe' })).toBe('invoice\u202egnp.exe');
  expect(displayName({ ...base, uri: '/%0A%1B%E2%80%AE' })).toBe('\n\u001b\u202e');
  expect(displayName({ ...base, uri: '/%20%20' })).toBe('object-0123456789ab.png');
});

it('names a file of an SMB share after the last segment of its path', () => {
  const uri = '\\\\FILESRV02\\projects\\badges\\new #1%20.jpg';
  expect(displayName({ ...base, uri, source: 'smb' })).toBe('new #1%20.jpg');
  expect(displayName({ ...base, uri: 'scans\\a.png' })).toBe('a.png');
});

it('labels types and dimensions', () => {
  expect(typeLabel('image/png')).toBe('PNG');
  expect(typeLabel('image/x-icon')).toBe('ICO');
  expect(typeLabel('image/avif')).toBe('AVIF');
  expect(dimensions({ width: 640, height: 480 })).toBe('640 × 480');
  expect(dimensions({ width: null, height: 480 })).toBeNull();
});
