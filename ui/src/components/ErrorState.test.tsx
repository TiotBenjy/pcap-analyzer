import '../i18n';
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ApiError } from '../api/client';
import { ErrorState } from './ErrorState';

describe('ErrorState', () => {
  it('shows the message of the view alone without error', () => {
    render(<ErrorState message="The DNS messages could not be loaded" />);
    expect(screen.getByRole('alert')).toHaveTextContent(/^The DNS messages could not be loaded$/);
  });

  it('adds the translated reason and the detail of an API problem', () => {
    render(
      <ErrorState
        message="The DNS messages could not be loaded"
        error={new ApiError(400, 'urn:netsift:problem:bad-request', 'q: too long', 'q: too long')}
      />,
    );
    expect(screen.getByText('The DNS messages could not be loaded')).toBeInTheDocument();
    expect(screen.getByText('The request was refused as invalid')).toBeInTheDocument();
    // The detail, in English, under "Technical details", closed by default.
    const detail = screen.getByText('q: too long');
    expect(detail).toHaveAttribute('lang', 'en');
    const details = detail.closest('details');
    expect(details).not.toBeNull();
    expect(details).not.toHaveAttribute('open');
    expect(screen.getByText('Technical details').tagName).toBe('SUMMARY');
  });

  it('keeps the untranslated title of a problem without detail out of sight', () => {
    render(<ErrorState message="Failed" error={new ApiError(500, 'urn:netsift:problem:internal', 'Internal error')} />);
    expect(screen.getByText('Internal error: the application log has the details.')).toBeInTheDocument();
    expect(screen.queryByText('Internal error')).not.toBeInTheDocument();
  });

  it('replaces the message by the reason of a session this version cannot read', () => {
    render(<ErrorState message="Failed" error={new ApiError(409, 'urn:netsift:problem:session-too-new', 'newer')} />);
    expect(
      screen.getByText('This session was created by a newer version of NetSift. Update the application to open it.'),
    ).toBeInTheDocument();
    expect(screen.queryByText('Failed')).not.toBeInTheDocument();
    expect(screen.queryByText('newer')).not.toBeInTheDocument();
  });

  it('shows nothing of a runtime error message', () => {
    render(<ErrorState message="Failed" error={new Error('TypeError at /home/user/app.js')} />);
    expect(screen.getByRole('alert')).toHaveTextContent(/^Failed$/);
  });
});
