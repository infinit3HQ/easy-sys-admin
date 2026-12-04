import { queryOptions } from '@tanstack/react-query'
import { api, call } from '#/lib/api'

// Live pages refresh on their own: the poller writes new snapshots every minute.
const LIVE = 15_000

export const q = {
  authConfig: () =>
    queryOptions({
      queryKey: ['auth-config'],
      queryFn: () => call(api().GET('/auth/config')),
      staleTime: Infinity,
    }),
  me: () =>
    queryOptions({
      queryKey: ['me'],
      queryFn: () => call(api().GET('/me')),
      staleTime: 60_000,
    }),
  twoFactor: () =>
    queryOptions({
      queryKey: ['two-factor'],
      queryFn: () => call(api().GET('/me/two-factor')),
    }),
  overview: () =>
    queryOptions({
      queryKey: ['overview'],
      queryFn: () => call(api().GET('/fleet/overview')),
      refetchInterval: LIVE,
    }),
  server: (id: number) =>
    queryOptions({
      queryKey: ['server', id],
      queryFn: () =>
        call(
          api().GET('/servers/{serverId}', {
            params: { path: { serverId: id } },
          }),
        ),
      refetchInterval: LIVE,
    }),
  metrics: (id: number, window: '1h' | '24h' | '7d' | '30d' | '90d') =>
    queryOptions({
      queryKey: ['metrics', id, window],
      queryFn: () =>
        call(
          api().GET('/servers/{serverId}/metrics', {
            params: { path: { serverId: id }, query: { window } },
          }),
        ),
      refetchInterval: window === '1h' ? 30_000 : 120_000,
    }),
  services: (id: number) =>
    queryOptions({
      queryKey: ['services', id],
      queryFn: () =>
        call(
          api().GET('/servers/{serverId}/services', {
            params: { path: { serverId: id } },
          }),
        ),
    }),
  containers: (id: number) =>
    queryOptions({
      queryKey: ['containers', id],
      queryFn: () =>
        call(
          api().GET('/servers/{serverId}/containers', {
            params: { path: { serverId: id } },
          }),
        ),
    }),
  imageCheck: (id: number) =>
    queryOptions({
      queryKey: ['image-check', id],
      queryFn: () =>
        call(
          api().GET('/servers/{serverId}/containers/image-check', {
            params: { path: { serverId: id } },
          }),
        ),
      staleTime: 10 * 60_000,
    }),
  access: (id: number) =>
    queryOptions({
      queryKey: ['access', id],
      queryFn: () =>
        call(
          api().GET('/servers/{serverId}/access', {
            params: { path: { serverId: id } },
          }),
        ),
    }),
  security: (id: number) =>
    queryOptions({
      queryKey: ['security', id],
      queryFn: () =>
        call(
          api().GET('/servers/{serverId}/security', {
            params: { path: { serverId: id } },
          }),
        ),
    }),
  recovery: (id: number) =>
    queryOptions({
      queryKey: ['recovery', id],
      queryFn: () =>
        call(
          api().GET('/servers/{serverId}/recovery', {
            params: { path: { serverId: id } },
          }),
        ),
    }),
  scan: (id: number) =>
    queryOptions({
      queryKey: ['scan', id],
      queryFn: () =>
        call(
          api().GET('/servers/{serverId}/scan', {
            params: { path: { serverId: id } },
          }),
        ),
    }),
  advisories: (id: number) =>
    queryOptions({
      queryKey: ['advisories', id],
      queryFn: () =>
        call(
          api().GET('/servers/{serverId}/advisories', {
            params: { path: { serverId: id } },
          }),
        ),
    }),
  jobs: (id: number) =>
    queryOptions({
      queryKey: ['jobs', id],
      queryFn: () =>
        call(
          api().GET('/servers/{serverId}/jobs', {
            params: { path: { serverId: id } },
          }),
        ),
    }),
  groups: () =>
    queryOptions({
      queryKey: ['groups'],
      queryFn: () => call(api().GET('/groups')),
    }),
  group: (id: number) =>
    queryOptions({
      queryKey: ['group', id],
      queryFn: () =>
        call(
          api().GET('/groups/{groupId}', { params: { path: { groupId: id } } }),
        ),
      refetchInterval: LIVE,
    }),
  runs: (
    filter: { groupId?: number; serverId?: number; limit?: number } = {},
  ) =>
    queryOptions({
      queryKey: ['runs', filter],
      queryFn: () => call(api().GET('/runs', { params: { query: filter } })),
      refetchInterval: LIVE,
    }),
  run: (id: number) =>
    queryOptions({
      queryKey: ['run', id],
      queryFn: () =>
        call(api().GET('/runs/{runId}', { params: { path: { runId: id } } })),
      refetchInterval: (query) =>
        query.state.data?.status === 'running' ? 3000 : false,
    }),
  plans: () =>
    queryOptions({
      queryKey: ['plans'],
      queryFn: () => call(api().GET('/plans')),
      refetchInterval: LIVE,
    }),
  datasets: () =>
    queryOptions({
      queryKey: ['datasets'],
      queryFn: () => call(api().GET('/datasets')),
    }),
  evidence: () =>
    queryOptions({
      queryKey: ['evidence'],
      queryFn: () => call(api().GET('/evidence')),
    }),
  keyExceptions: (id: number) =>
    queryOptions({
      queryKey: ['key-exceptions', id],
      queryFn: () =>
        call(
          api().GET('/servers/{serverId}/key-exceptions', {
            params: { path: { serverId: id } },
          }),
        ),
    }),
  keys: () =>
    queryOptions({
      queryKey: ['keys'],
      queryFn: () => call(api().GET('/keys')),
    }),
  identities: () =>
    queryOptions({
      queryKey: ['keys', 'identities'],
      queryFn: () => call(api().GET('/identities')),
    }),
  offboarding: (label: string) =>
    queryOptions({
      queryKey: ['keys', 'offboarding', label],
      queryFn: () =>
        call(api().GET('/offboarding', { params: { query: { label } } })),
    }),
  maintenance: () =>
    queryOptions({
      queryKey: ['maintenance'],
      queryFn: () => call(api().GET('/maintenance')),
    }),
  routing: () =>
    queryOptions({
      queryKey: ['routing'],
      queryFn: () => call(api().GET('/alerts/routing')),
    }),
  deliveries: (failed = false) =>
    queryOptions({
      queryKey: ['deliveries', failed],
      queryFn: () =>
        call(api().GET('/deliveries', { params: { query: { failed } } })),
      refetchInterval: LIVE,
    }),
  incident: (id: number) =>
    queryOptions({
      queryKey: ['incidents', 'one', id],
      refetchInterval: LIVE,
      queryFn: () =>
        call(
          api().GET('/incidents/{incidentId}', {
            params: { path: { incidentId: id } },
          }),
        ),
    }),
  incidents: (includeAcknowledged = false) =>
    queryOptions({
      queryKey: ['incidents', includeAcknowledged],
      queryFn: () =>
        call(
          api().GET('/incidents', {
            params: { query: { includeAcknowledged } },
          }),
        ),
    }),
  alerts: (all = false) =>
    queryOptions({
      queryKey: ['alerts', all],
      queryFn: () => call(api().GET('/alerts', { params: { query: { all } } })),
      refetchInterval: LIVE,
    }),
  alertRules: () =>
    queryOptions({
      queryKey: ['alert-rules'],
      queryFn: () => call(api().GET('/alerts/rules')),
    }),
  channels: () =>
    queryOptions({
      queryKey: ['channels'],
      queryFn: () => call(api().GET('/channels')),
    }),
  certs: () =>
    queryOptions({
      queryKey: ['certs'],
      queryFn: () => call(api().GET('/certs')),
    }),
  tokens: () =>
    queryOptions({
      queryKey: ['tokens'],
      queryFn: () => call(api().GET('/tokens')),
    }),
  activity: () =>
    queryOptions({
      queryKey: ['activity'],
      queryFn: () =>
        call(api().GET('/activity', { params: { query: { limit: 200 } } })),
    }),
  auditSinks: () =>
    queryOptions({
      queryKey: ['audit-sinks'],
      queryFn: () => call(api().GET('/audit-sinks')),
      refetchInterval: 30_000,
    }),
  sshKey: () =>
    queryOptions({
      queryKey: ['ssh-key'],
      queryFn: () => call(api().GET('/settings/ssh-key')),
      staleTime: Infinity,
    }),
  keyRotation: () =>
    queryOptions({
      queryKey: ['ssh-key', 'rotation'],
      queryFn: () => call(api().GET('/settings/ssh-key/rotation')),
      // Poll while servers are still being moved to the new key.
      refetchInterval: (query) =>
        query.state.data?.servers.some((s) => s.state === 'waiting')
          ? 3000
          : false,
    }),
  org: () =>
    queryOptions({
      queryKey: ['org'],
      queryFn: () => call(api().GET('/org')),
    }),
  watch: (id: number) =>
    queryOptions({
      queryKey: ['watch', id],
      queryFn: () =>
        call(
          api().GET('/servers/{serverId}/watch', {
            params: { path: { serverId: id } },
          }),
        ),
      refetchInterval: 60000,
    }),
  reachability: (id: number) =>
    queryOptions({
      queryKey: ['reachability', id],
      queryFn: () =>
        call(
          api().GET('/servers/{serverId}/reachability', {
            params: { path: { serverId: id } },
          }),
        ),
      refetchInterval: 15000,
    }),
  members: () =>
    queryOptions({
      queryKey: ['members'],
      queryFn: () => call(api().GET('/org/members')),
    }),
  invites: () =>
    queryOptions({
      queryKey: ['invites'],
      queryFn: () => call(api().GET('/org/invites')),
    }),
  teams: () =>
    queryOptions({
      queryKey: ['teams'],
      queryFn: () => call(api().GET('/org/teams')),
    }),
  groupShares: (id: number) =>
    queryOptions({
      queryKey: ['group-shares', id],
      queryFn: () =>
        call(
          api().GET('/groups/{groupId}/shares', {
            params: { path: { groupId: id } },
          }),
        ),
    }),
  shareLinks: (id: number) =>
    queryOptions({
      queryKey: ['share-links', id],
      queryFn: () =>
        call(
          api().GET('/groups/{groupId}/share-links', {
            params: { path: { groupId: id } },
          }),
        ),
    }),
  // Link previews: a failed preview (expired, used, wrong email) does not get better on retry.
  // The token goes in the body, never in a URL, so access logs do not hold it.
  invite: (token: string) =>
    queryOptions({
      queryKey: ['invite', token],
      queryFn: () => call(api().POST('/invites/preview', { body: { token } })),
      retry: false,
    }),
  sharePreview: (token: string) =>
    queryOptions({
      queryKey: ['share-preview', token],
      queryFn: () => call(api().POST('/shares/preview', { body: { token } })),
      retry: false,
    }),
}
