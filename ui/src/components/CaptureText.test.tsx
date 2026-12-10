import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import '../i18n';
import { setupUser } from '../test/user';
import { CaptureText, IsolatedText } from './CaptureText';
import { CopyButton } from './CopyButton';

describe('CaptureText', () => {
  it('renders ordinary text without any extra element', () => {
    const { container } = render(<CaptureText value="www.example.test" />);
    expect(container.innerHTML).toBe('www.example.test');
  });

  it('shows a bidirectional override as a mark, isolated left to right', () => {
    const { container } = render(<CaptureText value={'invoice\u202efdp.exe'} />);
    const root = container.firstElementChild as HTMLElement;
    expect(root).toHaveAttribute('dir', 'ltr');
    expect(root.className).toContain('[unicode-bidi:isolate]');
    // The override itself is never in the page.
    expect(container.textContent).toBe('invoiceU+202Efdp.exe');
    expect(container.textContent).not.toContain('\u202e');
    const mark = screen.getByRole('img', { name: 'Bidirectional control character U+202E' });
    expect(mark).toHaveAttribute('data-invisible', 'U+202E');
    expect(mark).toHaveAttribute('title', 'Bidirectional control character U+202E');
    // Atomic: a truncation ellipsis or a line break never falls inside the mark.
    expect(mark.className).toContain('inline-block');
    expect(mark.className).toContain('whitespace-nowrap');
  });

  it('groups a run of one character into one mark with its count', () => {
    render(<CaptureText value={`a${'\u200b'.repeat(4096)}b`} />);
    const mark = screen.getByRole('img', { name: 'Invisible character U+200B, 4,096 times' });
    expect(mark.textContent).toBe('U+200B \u00d74,096');
  });

  it('keeps the line breaks of a multiline text', () => {
    const { container } = render(<CaptureText multiline value={'NOTIFY * HTTP/1.1\r\nSERVER: x\u0000y\r\n'} />);
    expect(container.textContent).toBe('NOTIFY * HTTP/1.1\r\nSERVER: xU+0000y\r\n');
    expect(screen.getByRole('img', { name: 'Control character U+0000' })).toBeInTheDocument();
  });

  it('isolates right-to-left text without marks', () => {
    const { container } = render(<CaptureText value={'\u05e9\u05dc\u05d5\u05dd.exe'} />);
    expect(container.firstElementChild).toHaveAttribute('dir', 'ltr');
    expect(container.textContent).toBe('\u05e9\u05dc\u05d5\u05dd.exe');
  });

  it('translates the kind of a mark', async () => {
    const { default: i18n } = await import('../i18n');
    await i18n.changeLanguage('fr');
    try {
      render(<CaptureText value={'a\u200eb'} />);
      expect(screen.getByRole('img', { name: 'Caract\u00e8re de contr\u00f4le bidirectionnel U+200E' })).toBeInTheDocument();
    } finally {
      await i18n.changeLanguage('en');
    }
  });

  it('copies the raw value, invisible characters included', async () => {
    const user = setupUser();
    const writeText = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);
    const raw = 'invoice\u202efdp.exe\u200b';
    render(
      <span>
        <CaptureText value={raw} />
        <CopyButton value={raw} name="file name" />
      </span>,
    );
    await user.click(screen.getByRole('button', { name: 'Copy file name' }));
    expect(writeText).toHaveBeenCalledWith(raw);
  });

  it('isolates the fragments of one text once, marks kept in each fragment', () => {
    const value = 'a\u05e9\u05dc\u202eb';
    const { container } = render(
      <IsolatedText text={value}>
        <mark>
          <CaptureText value={'a\u05e9'} isolate={false} />
        </mark>
        <span>
          <CaptureText value={'\u05dc\u202eb'} isolate={false} />
        </span>
      </IsolatedText>,
    );
    // One isolation for the whole text, none per fragment.
    expect(container.querySelectorAll('[dir]')).toHaveLength(1);
    expect(container.firstElementChild).toHaveAttribute('dir', 'ltr');
    expect(container.querySelector('[data-invisible="U+202E"]')).not.toBeNull();
    expect(container.textContent).not.toContain('\u202e');
  });

  it('leaves ordinary fragments as they are', () => {
    const { container } = render(
      <IsolatedText text="plain">
        <CaptureText value="plain" isolate={false} />
      </IsolatedText>,
    );
    expect(container.innerHTML).toBe('plain');
  });
});
