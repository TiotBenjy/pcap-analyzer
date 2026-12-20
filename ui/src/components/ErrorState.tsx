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
   * API problem adds its translated reason below `message`, and the `detail` of the problem
   * document when the server sent one (fixed English texts, never paths nor secrets) under
   * "Technical details", closed by default.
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
      {secondary !== null && <p className="max-w-prose min-w-0 text-meta text-muted">{secondary}</p>}
      {detail !== null && (
        <details className="max-w-prose min-w-0 text-meta text-muted">
          <summary className="cursor-pointer">{t('errors.technicalDetails')}</summary>
          <p lang="en" className="mt-1 font-mono [overflow-wrap:anywhere]">
            {detail}
          </p>
        </details>
      )}
      {onRetry !== undefined && (
        <Button variant="secondary" onClick={onRetry}>
          {t('common.retry')}
        </Button>
      )}
    </div>
  );
}
