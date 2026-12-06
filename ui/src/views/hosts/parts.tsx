import { Link } from '@tanstack/react-router';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { NAV_ITEMS, type NavId } from '../../app/nav';
import { sessionPath } from '../../app/session';
import { cn } from '../../lib/cn';

/** Link to another view of the session (« See DNS »), keeping the time range. */
export function ViewLink({ sessionId, view }: { sessionId: string; view: NavId }) {
  const { t } = useTranslation();
  const item = NAV_ITEMS.find((i) => i.id === view);
  if (item === undefined || !item.enabled) return null;
  return (
    <Link to={sessionPath(sessionId, item.path) as never} className="text-meta whitespace-nowrap text-accent hover:underline">
      {t('views.hosts.page.see', { view: t(`nav.items.${view}`) })}
    </Link>
  );
}

/** A labelled block inside a section (sub-title and content). */
export function Block({ title, children, className }: { title: string; children: ReactNode; className?: string }) {
  return (
    <section className={cn('flex min-w-0 flex-col gap-2', className)}>
      <h3 className="text-meta font-medium text-muted">{title}</h3>
      {children}
    </section>
  );
}

/** Row of a definition list (label, value) that wraps under 640 px. */
export function Item({ label, children }: { label: ReactNode; children: ReactNode }) {
  return (
    <div className="grid min-w-0 gap-x-4 gap-y-0.5 sm:grid-cols-[minmax(0,11rem)_minmax(0,1fr)]">
      <dt className="text-muted">{label}</dt>
      <dd className="min-w-0 [overflow-wrap:anywhere]">{children}</dd>
    </div>
  );
}
