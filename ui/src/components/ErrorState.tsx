import { CircleAlert } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { ApiError } from '../api/client';
import { describeError, sessionVersionMessage } from '../lib/errors';
import { Button } from './Button';

interface ErrorStateProps {
  /** What failed, in the words of the view ("The DNS messages could not be loaded"). */
  message?: string;
  /**
   * The error itself: a session this version cannot read replaces `message` with its reason; an
   * API problem adds its translated reason, then the `detail` of the problem document when the
   * server sent one (fixed texts, never paths nor secrets), below `message`.
   */
  error?: unknown;
  onRetry?: () => void;
}

export function ErrorState({ message, error, onRetry }: ErrorStateProps) {
  const { t } = useTranslation();
  const version = sessionVersionMessage(t, error);
  // Only API problems: a runtime error message is not meant for the user.
  const api = error instanceof ApiError ? error : null;
  const reason = version === null && api !== null ? describeError(t, api).message : null;
  const main = version ?? message ?? reason ?? t('common.error');
  const secondary = reason !== null && reason !== main ? reason : null;
  const detail = version === null ? (api?.detail ?? null) : null;
  return (
    <div role="alert" className="flex flex-col items-center justify-center gap-2 px-4 py-10 text-center">
      <CircleAlert aria-hidden size={20} strokeWidth={1.75} className="text-danger" />
      <p className="font-medium">{main}</p>
      {(secondary !== null || detail !== null) && (
        <div className="flex max-w-prose min-w-0 flex-col gap-0.5 text-meta text-muted">
          {secondary !== null && <p>{secondary}</p>}
          {detail !== null && <p className="[overflow-wrap:anywhere]">{detail}</p>}
        </div>
      )}
      {onRetry !== undefined && (
        <Button variant="secondary" onClick={onRetry}>
          {t('common.retry')}
        </Button>
      )}
    </div>
  );
}
