import { ChevronDown } from 'lucide-react';
import { type ReactNode, useId } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/Button';
import { Card } from '../../components/Card';
import { ErrorState } from '../../components/ErrorState';
import { cn } from '../../lib/cn';
import { type SectionId, sectionDomId } from './sections';

interface HostSectionProps {
  id: SectionId;
  folded: boolean;
  onToggle: (id: SectionId) => void;
  /** More header content, before the fold button (counter, link to a view). */
  actions?: ReactNode;
  children: ReactNode;
  flush?: boolean;
  className?: string;
}

/** One foldable section of the host page: a card whose header holds its title and fold button. */
export function HostSection({ id, folded, onToggle, actions, children, flush = false, className }: HostSectionProps) {
  const { t } = useTranslation();
  const bodyId = useId();
  const title = t(`views.hosts.sections.${id}`);
  return (
    <div id={sectionDomId(id)} className={cn('min-w-0 scroll-mt-4', className)}>
      <Card
        title={title}
        bodyId={bodyId}
        collapsed={folded}
        flush={flush}
        actions={
          <>
            {!folded && actions}
            <Button
              variant="ghost"
              icon
              aria-expanded={!folded}
              aria-controls={folded ? undefined : bodyId}
              aria-label={t(folded ? 'views.hosts.page.unfold' : 'views.hosts.page.fold', { section: title })}
              title={t(folded ? 'views.hosts.page.unfold' : 'views.hosts.page.fold', { section: title })}
              onClick={() => {
                onToggle(id);
              }}
            >
              <ChevronDown aria-hidden size={16} strokeWidth={1.75} className={cn('transition-transform', folded && '-rotate-90')} />
            </Button>
          </>
        }
      >
        {children}
      </Card>
    </div>
  );
}

/** Error state of a section, with its retry. */
export function SectionError({ onRetry }: { onRetry: () => void }) {
  const { t } = useTranslation();
  return <ErrorState message={t('views.hosts.page.sectionError')} onRetry={onRetry} />;
}
