import {
  createHashHistory,
  type RouterHistory,
  createRootRoute,
  createRoute,
  createRouter,
  lazyRouteComponent,
  redirect,
  retainSearchParams,
} from '@tanstack/react-router';
import { AppShell } from '../components/AppShell';
import { RootRouteError, RouteError } from '../components/RouteError';
import { NotFoundView } from '../views/NotFoundView';
import { NAV_ITEMS } from './nav';
import { getLastSessionId } from './session';
import { validateRangeSearch } from './timeRange';

// Every view is code-split: its module (and any chart library it uses) loads on navigation.
//
// Route layout (ADR-010):
//   /captures                         sessions list and import (no session)
//   /settings                         preferences (no session)
//   /sessions/$sessionId/<view>       analysis views of one session (overview, sources, dns...)
//   /sessions/$sessionId/<view>/...   more routes of a view (`subPaths`: the page of one host)
//   /overview, /dns, ...              legacy entry points: redirect to the last opened session
//
// Errors: every route renders `RouteError` (inside the shell, so the navigation stays usable);
// an error in the shell itself falls back to `RootRouteError`, a full page. Never the TanStack
// default screen, which a release build cannot diagnose (no devtools).
const rootRoute = createRootRoute({
  component: AppShell,
  notFoundComponent: NotFoundView,
  errorComponent: RootRouteError,
});

const indexRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/',
  beforeLoad: () => {
    throw redirect({ to: '/captures' });
  },
});

const capturesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/captures',
  component: lazyRouteComponent(() => import('../views/sessions/CapturesView')),
});

const settingsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/settings',
  component: lazyRouteComponent(() => import('../views/settings/SettingsView')),
});

// --- Session-scoped views ---------------------------------------------------------------------

// The global time range (`from_us`, `to_us`, ADR-030) belongs to the session: validated here and
// kept when moving from one view of the session to another.
const sessionRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/sessions/$sessionId',
  validateSearch: validateRangeSearch,
  search: { middlewares: [retainSearchParams(['from_us', 'to_us'])] },
  component: lazyRouteComponent(() => import('../views/sessions/SessionLayout')),
});

const sessionIndexRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: '/',
  beforeLoad: ({ params }) => {
    throw redirect({ to: '/sessions/$sessionId/overview', params });
  },
});

// Every session view of the sidebar gets a route: its own code-split module (`load` of its
// `views/<folder>/<id>.view.ts`, ADR-035), or the shared placeholder.
const loadPlaceholder = () => import('../views/PlaceholderView');
const SESSION_ITEMS = NAV_ITEMS.filter((i) => i.scope === 'session');
const sessionViewRoutes = SESSION_ITEMS.flatMap((item) =>
  [item.path, ...(item.subPaths ?? []).map((sub) => `${item.path}${sub}`)].map((path) =>
    createRoute({
      getParentRoute: () => sessionRoute,
      path,
      component: lazyRouteComponent(item.load ?? loadPlaceholder),
    }),
  ),
);

// Legacy top-level paths (`/overview`, `/dns`...): last opened session, else the sessions list.
const legacyRoutes = SESSION_ITEMS.map((item) =>
  createRoute({
    getParentRoute: () => rootRoute,
    path: item.path,
    beforeLoad: () => {
      const sessionId = getLastSessionId();
      if (sessionId === null) throw redirect({ to: '/captures' });
      throw redirect({ to: `/sessions/$sessionId${item.path}`, params: { sessionId } });
    },
  }),
);

const routeTree = rootRoute.addChildren([
  indexRoute,
  capturesRoute,
  settingsRoute,
  sessionRoute.addChildren([
    sessionIndexRoute,
    ...sessionViewRoutes,
  ]),
  ...legacyRoutes,
]);

/** Application router; tests pass a memory history. */
export function createAppRouter(history: RouterHistory = createHashHistory()) {
  return createRouter({ routeTree, history, defaultPreload: 'intent', defaultErrorComponent: RouteError });
}

// Hash history: works identically under Vite, a static build, and the Tauri custom protocol.
export const router = createAppRouter();

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router;
  }
}
