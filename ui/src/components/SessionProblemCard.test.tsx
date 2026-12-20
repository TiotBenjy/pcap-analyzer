import '../i18n';
import { act, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { BUSY_RETRY_MS, SessionProblemCard } from './SessionProblemCard';

describe('SessionProblemCard', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('offers no retry for a session created by a newer version', () => {
    render(<SessionProblemCard problem="urn:netsift:problem:session-too-new" onRetry={vi.fn()} />);
    expect(
      screen.getByText('This session was created by a newer version of NetSift. Update the application to open it.'),
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Retry' })).not.toBeInTheDocument();
  });

  it('offers a retry for a failed upgrade', () => {
    render(<SessionProblemCard problem="urn:netsift:problem:session-upgrade-failed" onRetry={vi.fn()} />);
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
  });

  it('reads a session being upgraded again on its own', () => {
    vi.useFakeTimers();
    const onRetry = vi.fn();
    const { rerender } = render(<SessionProblemCard problem="urn:netsift:problem:session-busy" onRetry={onRetry} />);
    expect(screen.queryByRole('button', { name: 'Retry' })).not.toBeInTheDocument();
    act(() => {
      vi.advanceTimersByTime(BUSY_RETRY_MS - 1);
    });
    // A new render (new callback) does not restart the delay.
    rerender(<SessionProblemCard problem="urn:netsift:problem:session-busy" onRetry={onRetry} />);
    expect(onRetry).not.toHaveBeenCalled();
    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(onRetry).toHaveBeenCalledTimes(1);
    act(() => {
      vi.advanceTimersByTime(BUSY_RETRY_MS);
    });
    expect(onRetry).toHaveBeenCalledTimes(2);
  });
});
