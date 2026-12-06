import { useState } from 'react';
import { useImportState } from '../../../app/importTracker';
import { ProgressStep } from './ProgressStep';
import { ReviewStep } from './ReviewStep';
import { SelectStep } from './SelectStep';

/**
 * Import wizard (docs/specs/captures.md): 1. select a folder or file, 2. review the scan and
 * choose the groups, 3. follow the progress. Also adds chunks to an existing session
 * (`appendTo`, ADR-040). Rendered by the AppShell, so it can be closed while
 * the import goes on and reopened from the header indicator.
 */
export default function ImportWizard() {
  const { current, wizardKind, appendTo } = useImportState();
  const [path, setPath] = useState<string | null>(null);
  // Adding chunks takes a folder or a file: the first step lets the user switch.
  const [appendKind, setAppendKind] = useState(wizardKind);
  const kind = appendTo === null ? wizardKind : appendKind;

  if (current !== null) return <ProgressStep imp={current} />;
  if (path === null) {
    return <SelectStep kind={kind} onPick={setPath} {...(appendTo === null ? {} : { onKindChange: setAppendKind })} />;
  }
  return (
    <ReviewStep
      kind={kind}
      path={path}
      appendTo={appendTo}
      onBack={() => {
        setPath(null);
      }}
    />
  );
}
