import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { closeImportWizard, type PickKind, useImportState } from '../../../app/importTracker';
import { Dialog } from '../../../components/Dialog';

const STEP_LABELS = {
  1: 'views.import.stepSelect',
  2: 'views.import.stepReview',
  3: 'views.import.stepProgress',
} as const;

interface WizardDialogProps {
  step: 1 | 2 | 3;
  kind: PickKind;
  children: ReactNode;
  footer: ReactNode;
}

/** Frame shared by the wizard steps. Closing it never stops a running import. */
export function WizardDialog({ step, kind, children, footer }: WizardDialogProps) {
  const { t } = useTranslation();
  const { appendTo, current } = useImportState();
  const reanalysis = step === 3 && current?.kind === 'reanalyze';
  const title =
    step === 3
      ? reanalysis
        ? t('views.reanalyze.progressTitle', { name: current.name })
        : t('views.import.titleProgress')
      : appendTo !== null
        ? t('views.import.titleAppend', { name: appendTo.name })
        : kind === 'folder'
          ? t('views.import.titleFolder')
          : t('views.import.titleFile');
  return (
    <Dialog
      open
      size="lg"
      onClose={closeImportWizard}
      title={title}
      description={
        reanalysis ? t('views.reanalyze.progressDescription') : t('views.import.step', { n: step, label: t(STEP_LABELS[step]) })
      }
      footer={footer}
    >
      {children}
    </Dialog>
  );
}
