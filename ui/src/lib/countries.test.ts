import { afterEach, describe, expect, it, vi } from 'vitest';
import { countryName } from './countries';

describe('countryName', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('names a country in the language, the code otherwise', () => {
    expect(countryName('fr', 'en')).toBe('France');
    expect(countryName('DE', 'fr')).toBe('Allemagne');
    expect(countryName('not a code', 'en')).toBe('not a code');
  });

  it('builds the names of a language once', () => {
    const spy = vi.spyOn(Intl, 'DisplayNames');
    countryName('US', 'es');
    countryName('JP', 'es');
    countryName('BR', 'es');
    expect(spy).toHaveBeenCalledTimes(1);
  });
});
