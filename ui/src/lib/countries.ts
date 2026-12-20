/** ISO 3166-1 alpha-2 country code. */
export const COUNTRY_CODE = /^[A-Za-z]{2}$/;

// Building an `Intl.DisplayNames` costs far more than using one: lists name hundreds of countries.
const displayNames = new Map<string, Intl.DisplayNames | null>();

/** The region names of `lang`, built once (`null` when the runtime refuses the language). */
function regionNames(lang: string): Intl.DisplayNames | null {
  let names = displayNames.get(lang);
  if (names === undefined) {
    try {
      names = new Intl.DisplayNames([lang], { type: 'region' });
    } catch {
      names = null;
    }
    displayNames.set(lang, names);
  }
  return names;
}

/** Localized name of an ISO 3166-1 alpha-2 country code (the code itself when unknown). */
export function countryName(code: string, lang: string): string {
  if (!COUNTRY_CODE.test(code)) return code;
  const upper = code.toUpperCase();
  try {
    return regionNames(lang)?.of(upper) ?? upper;
  } catch {
    return upper;
  }
}

