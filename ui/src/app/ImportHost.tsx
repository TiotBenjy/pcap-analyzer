import { type QueryKey, useQueryClient } from '@tanstack/react-query';
import { lazy, Suspense, useEffect } from 'react';
import { sessionKeys } from '../api/sessionQueries';
import { onImportSettled, useImportState } from './importTracker';

// The wizard is code-split: it loads the first time an import is started.
const ImportWizard = lazy(() => import('../views/sessions/import/ImportWizard'));

/** True when `key` names the session `id` (session-scoped query keys hold the id as a value). */
function mentions(key: QueryKey, id: string): boolean {
  return JSON.stringify(key).includes(JSON.stringify(id));
}

/**
 * Mounted once by the AppShell: renders the import wizard when it is open (from any view) and
 * refreshes the session queries when the tracked import ends.
 */
export function ImportHost() {
  const qc = useQueryClient();
  const { wizardOpen } = useImportState();

  useEffect(
    () =>
      onImportSettled((imp) => {
        void qc.invalidateQueries({ queryKey: sessionKeys.all });
        // Chunks added to a session (ADR-040) change every view of it, not only its summary.
        void qc.invalidateQueries({ predicate: (q) => mentions(q.queryKey, imp.sessionId) });
      }),
    [qc],
  );

  if (!wizardOpen) return null;
  return (
    <Suspense fallback={null}>
      <ImportWizard />
    </Suspense>
  );
}
