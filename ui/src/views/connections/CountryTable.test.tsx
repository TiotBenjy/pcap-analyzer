import { render, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import type { CountrySide } from '../../api/types/CountrySide';
import i18n from '../../i18n';
import { setViewportWide } from '../../test/renderApp';
import { setupUser } from '../../test/user';
import { CountryTable } from './CountryMap';

const side: CountrySide = {
  countries: [
    { country: 'US', bytes: 9_999_000, hosts: 12 },
    { country: 'GB', bytes: 1_000, hosts: 1 },
  ],
  unknown: { bytes: 0, hosts: 0 },
  local: { bytes: 0, hosts: 0 },
  total_bytes: 10_000_000,
};

async function openTable() {
  await setupUser().click(screen.getByText('Table of the 2 countries'));
  return screen.getByRole('table', { name: 'Bytes per country: Destinations' });
}

describe('CountryTable', () => {
  afterEach(async () => {
    setViewportWide(true);
    await i18n.changeLanguage('en');
  });

  it('writes a tiny but real share as below 0.1 %, never 0 %', async () => {
    setViewportWide(true);
    render(<CountryTable side={side} title="Destinations" />);
    const rows = within(await openTable()).getAllByRole('row');
    expect(rows[2]).toHaveTextContent(/United Kingdom.*< 0\.1\s?%/);
    expect(rows[2]).not.toHaveTextContent(/\b0\s?%/);
    // Long names are cut with their full text in a title.
    expect(within(rows[1] as HTMLElement).getByTitle('United States')).toHaveAttribute('data-testid', 'truncatable');
  });

  it('scrolls in its own box from 768 px only', async () => {
    setViewportWide(true);
    const { unmount } = render(<CountryTable side={side} title="Destinations" />);
    await openTable();
    expect(screen.getByTestId('country-table-scroll')).toHaveClass('overflow-auto');
    unmount();
    setViewportWide(false);
    render(<CountryTable side={side} title="Destinations" />);
    await openTable();
    expect(screen.getByTestId('country-table-scroll')).not.toHaveClass('overflow-auto');
  });

  it('spaces the French sign of a tiny share', async () => {
    await i18n.changeLanguage('fr');
    render(<CountryTable side={side} title="Destinations" />);
    await setupUser().click(screen.getByText('Tableau des 2 pays'));
    const cell = screen.getByText(/^< 0,1\s?%$/);
    expect(cell.textContent?.startsWith('<\u00a0')).toBe(true);
  });
});
