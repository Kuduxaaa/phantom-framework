/**
 * Route table — one entry per primary view in the application shell.
 *
 * `/` opens the agent. Each route names itself in `meta.title`; the document title follows
 * the route as "<title> · Phantom", so browser tabs and history read
 * clearly when several Phantom views are open. A route marked
 * `dynamicTitle` (a tag's page) sets the title itself once its data is
 * known. A `standalone` route (the first-run onboarding) renders
 * full-screen instead of inside the app shell.
 *
 * Before every navigation the setup guard asks the backend once whether
 * first-run setup is complete and sends an unset workstation to
 * `/welcome` (`utils/setup/guard.ts`).
 */

import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router'
import { programsConnected } from '@/composables/useModules'
import { useBountyStore } from '@/stores/bounty'
import { useSetupStore } from '@/stores/setup'
import { OVERVIEW_PATH } from '@/utils/navItems'
import { WELCOME_PATH, setupRedirect } from '@/utils/setup/guard'

const routes: RouteRecordRaw[] = [
  {
    path: WELCOME_PATH,
    name: 'welcome',
    meta: { title: 'Welcome', standalone: true },
    component: () => import('@/views/WelcomeView.vue'),
  },
  {
    path: '/',
    redirect: '/agent',
  },
  {
    path: OVERVIEW_PATH,
    name: 'overview',
    meta: { title: 'Overview' },
    component: () => import('@/views/OverviewView.vue'),
  },
  {
    path: '/targets/:id(\\d+)?',
    name: 'targets',
    meta: { title: 'Targets' },
    component: () => import('@/views/TargetsView.vue'),
  },
  {
    path: '/findings',
    redirect: (to) => ({ path: '/targets', query: to.query }),
  },
  {
    path: '/findings/:id(\\d+)',
    redirect: (to) => ({ path: '/targets', query: { finding: String(to.params.id) } }),
  },
  {
    path: '/assets',
    name: 'assets',
    meta: { title: 'Assets' },
    component: () => import('@/views/AssetsView.vue'),
  },
  {
    path: '/recon/:id(\\d+)?',
    name: 'recon',
    meta: { title: 'Recon' },
    component: () => import('@/views/ReconView.vue'),
  },
  {
    path: '/browser/live/:session?',
    name: 'browser-live',
    meta: { title: 'Live view', standalone: true },
    component: () => import('@/views/BrowserLiveView.vue'),
  },
  {
    path: '/programs',
    name: 'programs',
    meta: { title: 'Programs' },
    beforeEnter: async () => {
      const bounty = useBountyStore()

      await bounty.loadAccounts().catch(() => undefined)

      return programsConnected.value || { path: '/settings', query: { section: 'programs' } }
    },
    component: () => import('@/views/ProgramsView.vue'),
  },
  {
    path: '/browser',
    name: 'browser',
    meta: { title: 'Browser' },
    component: () => import('@/views/BrowserView.vue'),
  },
  {
    path: '/scans/:id(\\d+)?',
    name: 'scans',
    meta: { title: 'Scans' },
    component: () => import('@/views/ScansView.vue'),
  },
  {
    path: '/autopilot/:id(\\d+)?',
    name: 'autopilot',
    meta: { title: 'Autopilot' },
    component: () => import('@/views/AutopilotView.vue'),
  },
  {
    path: '/plans/:id(\\d+)?',
    name: 'plans',
    meta: { title: 'Plans' },
    component: () => import('@/views/PlansView.vue'),
  },
  {
    path: '/scans/:id(\\d+)/map',
    name: 'scan-map',
    meta: { title: 'Map', standalone: true },
    component: () => import('@/views/ScanMapView.vue'),
  },
  {
    path: '/signatures',
    name: 'signatures',
    meta: { title: 'Signatures' },
    component: () => import('@/views/SignaturesView.vue'),
  },
  {
    path: '/skills',
    name: 'skills',
    meta: { title: 'Skills' },
    component: () => import('@/views/SkillsView.vue'),
  },
  {
    path: '/files',
    name: 'files',
    meta: { title: 'Files' },
    component: () => import('@/views/FilesView.vue'),
  },
  {
    path: '/payloads',
    name: 'payloads',
    meta: { title: 'Payloads' },
    component: () => import('@/views/PayloadsView.vue'),
  },
  {
    path: '/proxy',
    name: 'proxy',
    meta: { title: 'Proxy' },
    component: () => import('@/views/ProxyView.vue'),
  },
  {
    path: '/workflows',
    name: 'workflows',
    meta: { title: 'Workflows' },
    component: () => import('@/views/WorkflowsView.vue'),
  },
  {
    path: '/notes',
    name: 'notes',
    meta: { title: 'Notes' },
    component: () => import('@/views/NotesView.vue'),
  },
  {
    path: '/reports',
    name: 'reports',
    meta: { title: 'Reports' },
    component: () => import('@/views/ReportsView.vue'),
  },
  {
    path: '/agent',
    name: 'agent',
    meta: { title: 'Agent' },
    component: () => import('@/views/AgentView.vue'),
  },
  {
    path: '/settings',
    name: 'settings',
    meta: { title: 'Settings' },
    component: () => import('@/views/SettingsView.vue'),
  },
  {
    path: '/settings/:section',
    redirect: (to) => ({ path: '/settings', query: { section: String(to.params.section), ...to.query } }),
  },
  {
    path: '/tags/:id',
    name: 'tag',
    meta: { title: 'Tag', dynamicTitle: true },
    component: () => import('@/views/TagView.vue'),
  },
  {
    path: '/:pathMatch(.*)*',
    name: 'missing',
    meta: { title: 'Page not found' },
    component: () => import('@/views/MissingView.vue'),
  },
]

const router = createRouter({
  history: createWebHistory(import.meta.env.BASE_URL),
  routes,
})

router.beforeEach(async (to) => {
  const state = await useSetupStore().ensure()

  return setupRedirect({ path: to.path, query: to.query }, state, import.meta.env.DEV) ?? true
})

router.afterEach((to) => {
  if (to.meta.dynamicTitle) {
    return
  }

  const title = typeof to.meta.title === 'string' ? to.meta.title : ''

  document.title = title ? `${title} · Phantom` : 'Phantom'
})

export default router
