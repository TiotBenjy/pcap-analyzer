import { Link, useRouterState } from '@tanstack/react-router';
import { PanelLeftClose, PanelLeftOpen, X } from 'lucide-react';
import { useLayoutEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { NAV_GROUPS, NAV_ITEMS, type NavItem, navHref, SETTINGS_ITEM } from '../app/nav';
import { useNavCounts } from '../app/navCounts';
import { useViewRange } from '../app/timeRange';
import { useActiveSessionId } from '../app/session';
import { cn } from '../lib/cn';
import { formatCount } from '../lib/format';
import { revealScrollTop } from '../lib/reveal';
import { Badge } from './Badge';
import { Button } from './Button';

interface SidebarProps {
  collapsed: boolean;
  /** Desktop only: collapse/expand control. */
  onToggleCollapsed?: () => void;
  /** Drawer only: close control. */
  onClose?: () => void;
}

export function Sidebar({ collapsed, onToggleCollapsed, onClose }: SidebarProps) {
  const { t } = useTranslation();
  // Session views point to the session in the URL, else the last opened one.
  const sessionId = useActiveSessionId();
  // Item counts of the session in the URL (badges); views at 0 are dimmed.
  const counts = useNavCounts();
  // The counts stay those of the whole session under a time range: their tooltip says so.
  const ranged = useViewRange() !== null;
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const listRef = useRef<HTMLDivElement>(null);

  // The active entry of a view at the bottom of the list (opened from a link, a reload, the
  // drawer) is scrolled into view; only this list scrolls, never the page.
  useLayoutEffect(() => {
    const list = listRef.current;
    const active = list?.querySelector('[aria-current="page"]');
    if (list == null || active == null) return;
    const top = revealScrollTop(list.getBoundingClientRect(), active.getBoundingClientRect(), list.scrollTop);
    if (top !== list.scrollTop) list.scrollTop = top;
  }, [pathname, collapsed, sessionId]);

  return (
    <nav
      aria-label={t('app.name')}
      className={cn(
        'flex h-full flex-col border-r border-line bg-surface',
        collapsed ? 'w-14' : 'w-60',
      )}
    >
      <div className={cn('flex h-12 shrink-0 items-center border-b border-line', collapsed ? 'justify-center' : 'gap-2 px-4')}>
        <img src="./favicon.svg" alt="" width={20} height={20} className="shrink-0" />
        {!collapsed && <span className="truncate font-semibold">{t('app.name')}</span>}
        {onClose !== undefined && (
          <Button variant="ghost" icon className="ml-auto" aria-label={t('nav.closeMenu')} onClick={onClose}>
            <X aria-hidden size={20} strokeWidth={1.75} />
          </Button>
        )}
      </div>

      {/* Positioned: the `sr-only` labels of a collapsed sidebar stay inside this scroll area. */}
      <div ref={listRef} className="relative min-h-0 flex-1 overflow-y-auto py-2">
        {NAV_GROUPS.map((group) => (
          <div key={group} className="mb-2">
            {/* `start` (Captures) has no heading: it lists every session, not one of them. */}
            {!collapsed && group !== 'start' && (
              <div className="px-4 pt-2 pb-1 text-meta font-medium tracking-wide text-faint uppercase">
                {t(`nav.groups.${group}`)}
              </div>
            )}
            <ul className="flex flex-col gap-0.5 px-2">
              {NAV_ITEMS.filter((i) => i.group === group).map((item) => (
                <li key={item.id}>
                  <SidebarEntry
                    item={item}
                    href={navHref(item, sessionId)}
                    collapsed={collapsed}
                    count={counts?.[item.id]}
                    ranged={ranged}
                  />
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>

      <div className="flex shrink-0 flex-col gap-0.5 border-t border-line p-2">
        <SidebarEntry item={SETTINGS_ITEM} href={SETTINGS_ITEM.path} collapsed={collapsed} count={undefined} ranged={false} />
        {onToggleCollapsed !== undefined && (
          <button
            type="button"
            onClick={onToggleCollapsed}
            aria-label={collapsed ? t('nav.expand') : t('nav.collapse')}
            title={collapsed ? t('nav.expand') : t('nav.collapse')}
            className={cn(
              'flex h-8 items-center gap-3 rounded-md text-muted hover:bg-subtle hover:text-fg',
              collapsed ? 'justify-center' : 'px-2',
            )}
          >
            {collapsed ? (
              <PanelLeftOpen aria-hidden size={20} strokeWidth={1.75} />
            ) : (
              <PanelLeftClose aria-hidden size={20} strokeWidth={1.75} />
            )}
            {!collapsed && <span className="truncate">{t('nav.collapse')}</span>}
          </button>
        )}
      </div>
    </nav>
  );
}

interface SidebarEntryProps {
  item: NavItem;
  /** Resolved target; `null` when the view needs a session and none is open. */
  href: string | null;
  collapsed: boolean;
  count: number | undefined;
  /** A time range applies to the views: the badge says that its count is the whole session's. */
  ranged: boolean;
}

function SidebarEntry({ item, href, collapsed, count, ranged }: SidebarEntryProps) {
  const { t } = useTranslation();
  const label = t(`nav.items.${item.id}`);
  const Icon = item.icon;
  const base = cn('flex h-8 items-center gap-3 rounded-md', collapsed ? 'justify-center' : 'px-2');

  if (!item.enabled || href === null) {
    const title = item.enabled ? t('nav.needsSession', { label }) : t('nav.unavailableItem', { label });
    return (
      <span aria-disabled="true" title={title} className={cn(base, 'cursor-not-allowed text-faint opacity-60')}>
        <Icon aria-hidden size={20} strokeWidth={1.75} className="shrink-0" />
        {!collapsed && <span className="truncate">{label}</span>}
        {collapsed && <span className="sr-only">{title}</span>}
      </span>
    );
  }

  return (
    <Link
      to={href}
      title={collapsed ? label : undefined}
      className={cn(base, 'text-muted hover:bg-subtle/50 hover:text-fg')}
      activeProps={{ className: 'bg-accent-soft !text-accent font-medium', 'aria-current': 'page' }}
    >
      {/* A view at 0 stays a link: only its icon and label are lighter, not like a disabled entry. */}
      <Icon aria-hidden size={20} strokeWidth={1.75} className={cn('shrink-0', count === 0 && 'opacity-70')} />
      {!collapsed && <span className={cn('min-w-0 flex-1 truncate', count === 0 && 'opacity-70')}>{label}</span>}
      {/* The count is shown, not part of the name of the link (the Overview cards say it too). */}
      {!collapsed && count !== undefined && (
        <span aria-hidden className="shrink-0" title={ranged ? t('timeRange.wholeSession') : undefined}>
          <Badge>{formatCount(count)}</Badge>
        </span>
      )}
      {collapsed && <span className="sr-only">{label}</span>}
    </Link>
  );
}
