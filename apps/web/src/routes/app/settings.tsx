import { Link, createFileRoute } from '@tanstack/react-router'
import {
  useMutation,
  useQuery,
  useQueryClient,
  useSuspenseQuery,
} from '@tanstack/react-query'
import { useState } from 'react'
import { KeyRoundIcon, LogOutIcon } from 'lucide-react'
import type { Schemas, Scope } from '@esa/api'
import { ApiError, api, call } from '#/lib/api'
import { siteOrigin } from '#/lib/origin'
import { q } from '#/lib/queries'
import { AuditExport } from '#/components/audit-export'
import { PricingDialog } from '#/components/pricing'
import { TwoFactorPanel } from '#/components/two-factor'
import { Ago } from '#/components/time'
import {
  Choice,
  ConfirmDialog,
  CopyBlock,
  ErrorBanner,
  Field,
  Notice,
  PageHeader,
  Panel,
  Toggle,
} from '#/components/kit'
import { Badge } from '#/components/ui/badge'
import { Button } from '#/components/ui/button'
import { Input } from '#/components/ui/input'
import { Separator } from '#/components/ui/separator'
import { useRole } from './route'

export const Route = createFileRoute('/app/settings')({
  head: () => ({ meta: [{ title: 'Settings · easy-sys-admin' }] }),
  component: Settings,
})

type KeyRotationServer = Schemas['KeyRotationServer']

// The control plane accepts 1 to 365 days and has no tokens that never expire.
const expiryOptions = [
  { value: '30', label: '30 days' },
  { value: '90', label: '90 days' },
  { value: '365', label: '365 days' },
]

const scopeText: Record<Scope, string> = {
  read: 'Read the board, servers, runs, and alerts',
  'logs:read': 'Read server and container logs',
  actions: 'Start runs and service or container actions',
  admin: 'Change servers, groups, rules, and certificates',
}

function Settings() {
  const origin = siteOrigin()
  const { data: me } = useSuspenseQuery(q.me())
  const { isOwner } = useRole()
  // An organization that requires two-factor sign-in refuses everything else
  // until the user turns it on, so show only what they can use. The
  // two-factor panel keeps its place in both layouts, so the recovery codes
  // it shows after setup survive the switch.
  const blocked = me.twoFactorRequired
  return (
    <div>
      <PageHeader kicker="Account" title="Settings" />
      {blocked ? (
        <Notice tone="warn" title="Two-factor sign-in required">
          {me.account.name} requires two-factor sign-in. Turn it on below to
          keep working there, or switch to another space in the menu.
        </Notice>
      ) : (
        <Plan />
      )}
      <div className="mt-6 grid gap-6 xl:grid-cols-2">
        <div className="min-w-0 space-y-6">
          <TwoFactorPanel viaToken={me.viaToken} />
          {!blocked && <Tokens origin={origin} />}
        </div>
        <div className="min-w-0 space-y-6">
          {!blocked && <SshKey />}
          <Sessions />
          {!blocked && (
            <Panel title="CLI">
              <CopyBlock
                className="lg:w-full"
                value={`esa login ${origin} --token esa_…\nesa status\nesa servers show <name>\nesa runs start measure --group <group>`}
              />
            </Panel>
          )}
        </div>
      </div>
      {isOwner && !blocked && <AuditExport />}
    </div>
  )
}

function Plan() {
  const { data: me } = useSuspenseQuery(q.me())
  const [open, setOpen] = useState(false)
  const orgCap = me.limits.maxOrganizations
  return (
    <Panel
      title="Plan"
      actions={
        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={() => setOpen(true)}
        >
          Compare plans
        </Button>
      }
    >
      <p>
        Nothing is charged. The current plan is Free Beta. This space can hold{' '}
        <span className="num">{me.limits.maxServers}</span> servers. You can own{' '}
        <span className="num">{orgCap}</span>{' '}
        {orgCap === 1 ? 'organization' : 'organizations'} besides your personal
        space.
      </p>
      <PricingDialog open={open} onOpenChange={setOpen} />
    </Panel>
  )
}

function Tokens({ origin }: { origin: string }) {
  const qc = useQueryClient()
  const { canAct } = useRole()
  const tokens = useQuery(q.tokens())
  const [name, setName] = useState('')
  const [scopes, setScopes] = useState<Array<Scope>>(['read'])
  const [days, setDays] = useState(90)
  const [forMcp, setForMcp] = useState(true)
  const [secret, setSecret] = useState<string | null>(null)
  const [secretMcp, setSecretMcp] = useState(false)
  const create = useMutation({
    mutationFn: () =>
      call(
        api().POST('/tokens', {
          body: { name, scopes, expiresInDays: days, mcp: forMcp },
        }),
      ),
    onSuccess: (r) => {
      setSecret(r.secret)
      setSecretMcp(r.token.mcp)
      setName('')
      setScopes(['read'])
      return qc.invalidateQueries({ queryKey: ['tokens'] })
    },
  })
  const revoke = useMutation({
    mutationFn: (id: number) =>
      call(
        api().DELETE('/tokens/{tokenId}', {
          params: { path: { tokenId: id } },
        }),
      ),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['tokens'] }),
  })

  const mcp = JSON.stringify(
    {
      mcpServers: {
        esa: {
          type: 'http',
          url: `${origin}/mcp`,
          headers: { Authorization: `Bearer ${secret ?? 'esa_…'}` },
        },
      },
    },
    null,
    2,
  )
  const list = tokens.data?.items ?? []

  return (
    <Panel title="API tokens · CLI and MCP">
      {secret && (
        <div className="mb-6 space-y-3">
          <Notice tone="warn">
            Copy the token now. esa stores only a hash and cannot show it again.
          </Notice>
          <CopyBlock value={secret} />
          {secretMcp && (
            <>
              <div className="label pt-1">MCP client config</div>
              <CopyBlock value={mcp} />
            </>
          )}
        </div>
      )}
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault()
          create.mutate()
        }}
      >
        <div className="grid gap-4 sm:grid-cols-[2fr_1fr]">
          <Field label="Name">
            <Input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="claude on laptop"
              required
            />
          </Field>
          <Field label="Expires after">
            <Choice
              value={String(days)}
              onChange={(v) => setDays(Number(v))}
              options={expiryOptions}
            />
          </Field>
        </div>
        <Toggle
          checked={forMcp}
          onChange={setForMcp}
          label="For an MCP client"
          hint="Every call with this token counts as MCP, also when it is sent to the API directly. Changes then need an owner to allow MCP to make changes on the Organization page. Turn this off for a token you use in the esa CLI or a script."
        />
        <fieldset>
          <legend className="label mb-1">Scopes</legend>
          <p className="mb-2 text-xs text-muted-foreground">
            New tokens can only read. Add other scopes only when you need them.
          </p>
          {(Object.keys(scopeText) as Array<Scope>).map((s) => (
            <Toggle
              key={s}
              checked={scopes.includes(s)}
              onChange={(on) =>
                setScopes(
                  on
                    ? [...scopes, s]
                    : scopes.filter((x) => x !== s || s === 'read'),
                )
              }
              label={<span className="font-mono text-xs">{s}</span>}
              hint={
                scopeText[s] +
                (s !== 'read' && !canAct ? ' (needs the admin role)' : '')
              }
            />
          ))}
        </fieldset>
        <ErrorBanner error={create.error} />
        <Button
          type="submit"
          busy={create.isPending}
          className="w-full sm:w-auto"
        >
          <KeyRoundIcon /> Create token
        </Button>
      </form>
      {list.length > 0 && (
        <>
          <Separator className="my-5" />
          <ul className="space-y-3">
            {list.map((t) => (
              <li
                key={t.id}
                className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-xs"
              >
                <span
                  className={
                    t.revokedAt ? 'text-faint line-through' : 'text-ink'
                  }
                >
                  {t.name}
                </span>
                <span className="text-faint">{t.prefix}…</span>
                <span className="flex flex-wrap gap-1">
                  {t.mcp && <Badge variant="amber">mcp</Badge>}
                  {t.scopes.map((s) => (
                    <Badge key={s} variant="outline">
                      {s}
                    </Badge>
                  ))}
                </span>
                <span className="ml-auto flex items-center gap-2">
                  <span className="text-faint">
                    {t.revokedAt ? (
                      'revoked'
                    ) : t.lastUsedAt ? (
                      <>
                        used <Ago iso={t.lastUsedAt} />
                      </>
                    ) : (
                      'never used'
                    )}
                  </span>
                  {!t.revokedAt && (
                    <Button
                      size="xs"
                      variant="ghost"
                      className="hover:text-fail"
                      onClick={() => revoke.mutate(t.id)}
                      busy={revoke.isPending && revoke.variables === t.id}
                    >
                      revoke
                    </Button>
                  )}
                </span>
              </li>
            ))}
          </ul>
        </>
      )}
    </Panel>
  )
}

function Sessions() {
  const logoutAll = useMutation({
    mutationFn: async () => {
      const res = await fetch('/auth/logout-all', {
        method: 'POST',
        credentials: 'same-origin',
        redirect: 'manual',
      })
      // The control plane answers with a redirect to /login, which fetch reports as opaque.
      if (res.type !== 'opaqueredirect' && !res.ok)
        throw new Error(`Sign out failed (HTTP ${res.status}).`)
    },
    onSuccess: () => window.location.assign('/login?signed_out=1'),
  })
  return (
    <Panel title="Sessions">
      <p className="mb-3 text-xs text-muted-foreground">
        Sign out on every browser and device where you are signed in, including
        this one.
      </p>
      <ErrorBanner error={logoutAll.error} className="mb-3" />
      <Button
        variant="outline"
        className="w-full sm:w-auto"
        busy={logoutAll.isPending}
        onClick={() => logoutAll.mutate()}
      >
        <LogOutIcon /> Sign out everywhere
      </Button>
    </Panel>
  )
}

function SshKey() {
  const key = useQuery(q.sshKey())
  const { isOwner } = useRole()
  return (
    <Panel title="Control plane SSH key">
      <p className="mb-3 text-xs text-muted-foreground">
        esa logs in to servers as the esa user with this key. It may run only
        esa-helper there. To enroll a server by hand, put it in{' '}
        <span className="font-mono">~esa/.ssh/authorized_keys</span> with the{' '}
        <span className="font-mono">restrict</span> option.
      </p>
      {key.data && (
        <>
          <CopyBlock value={key.data.publicKey} />
          <p className="mt-2 font-mono text-[11px] break-all text-muted-foreground">
            {key.data.fingerprint}
          </p>
        </>
      )}
      {isOwner && <KeyRotation />}
    </Panel>
  )
}

const rotationStateText: Record<KeyRotationServer['state'], string> = {
  rotated: 'New key',
  waiting: 'Working',
  attention: 'Old key',
}

const rotationStateClass: Record<KeyRotationServer['state'], string> = {
  rotated: 'text-ok',
  waiting: 'text-pending',
  attention: 'text-warn',
}

function KeyRotation() {
  const qc = useQueryClient()
  const rotation = useQuery(q.keyRotation())
  const [confirmForce, setConfirmForce] = useState(false)
  const refresh = () => qc.invalidateQueries({ queryKey: ['ssh-key'] })
  const start = useMutation({
    mutationFn: () => call(api().POST('/settings/ssh-key/rotation')),
    onSuccess: refresh,
  })
  const finish = useMutation({
    mutationFn: (force: boolean) =>
      call(
        api().POST('/settings/ssh-key/rotation/finish', { body: { force } }),
      ),
    onSuccess: () => {
      setConfirmForce(false)
      void refresh()
    },
  })
  const r = rotation.data
  if (!r) return <ErrorBanner error={rotation.error} className="mt-4" />
  const servers = r.servers
  const left = servers.filter((s) => s.state !== 'rotated').length
  const working = servers.some((s) => s.state === 'waiting')
  const error = start.error ?? finish.error
  return (
    <div className="mt-5">
      <Separator className="mb-4" />
      <p className="label mb-2">Rotate the key</p>
      {needsReauth(error) ? (
        <Notice tone="warn" className="mb-3">
          Sign in again to rotate the SSH key.{' '}
          <Link
            className="font-semibold underline"
            to="/login"
            search={{ return_to: '/app/settings' }}
          >
            Sign in again
          </Link>
        </Notice>
      ) : (
        <ErrorBanner error={error} className="mb-3" />
      )}
      {!r.active ? (
        <>
          <p className="mb-3 text-xs text-muted-foreground">
            esa makes a new key, adds it on every SSH server next to the old
            one, checks that it can log in with it, and then removes the old
            one. Outbound servers do not use this key. Owners only, and you must
            have signed in within the last 15 minutes.
          </p>
          <Button
            variant="outline"
            className="w-full sm:w-auto"
            busy={start.isPending}
            onClick={() => start.mutate()}
          >
            <KeyRoundIcon /> Start rotation
          </Button>
        </>
      ) : (
        <>
          <p className="mb-2 text-xs text-muted-foreground">
            New key{' '}
            <span className="font-mono break-all">{r.next?.fingerprint}</span>
            {r.startedAt && (
              <>
                , started <Ago iso={r.startedAt} />
              </>
            )}
            . {servers.length - left} of {servers.length} servers have it.
          </p>
          {left === 0 && !working ? (
            <Notice tone="ok" className="mb-3">
              Every SSH server has the new key. Finish to retire the old one.
            </Notice>
          ) : (
            !working && (
              <Notice tone="warn" className="mb-3">
                {left === 1
                  ? '1 server still has'
                  : `${left} servers still have`}{' '}
                the old key. Fix the problem and try again, or reinstall the
                helper, which installs the new key.
              </Notice>
            )
          )}
          <div className="flex flex-col gap-2 sm:flex-row">
            {left === 0 ? (
              <Button
                className="w-full sm:w-auto"
                busy={finish.isPending}
                disabled={working}
                onClick={() => finish.mutate(false)}
              >
                Finish rotation
              </Button>
            ) : (
              <>
                <Button
                  variant="outline"
                  className="w-full sm:w-auto"
                  busy={start.isPending}
                  disabled={working}
                  onClick={() => start.mutate()}
                >
                  Try again
                </Button>
                <Button
                  variant="destructive"
                  className="w-full sm:w-auto"
                  disabled={working}
                  onClick={() => setConfirmForce(true)}
                >
                  Force finish
                </Button>
              </>
            )}
          </div>
        </>
      )}
      {servers.length > 0 && (
        <ul className="mt-4 divide-y divide-line rounded-md border border-line">
          {servers.map((s) => (
            <li key={s.id} className="px-3 py-2 text-xs">
              <div className="flex items-center justify-between gap-3">
                <Link
                  to="/app/servers/$serverId"
                  params={{ serverId: s.id }}
                  className="min-w-0 truncate font-medium text-ink hover:underline"
                >
                  {s.name}
                </Link>
                <span
                  className={`label shrink-0 ${rotationStateClass[s.state]}`}
                >
                  {rotationStateText[s.state]}
                </span>
              </div>
              {s.note && (
                <p className="mt-1 break-words text-muted-foreground">
                  {s.note}
                </p>
              )}
            </li>
          ))}
        </ul>
      )}
      <ConfirmDialog
        open={confirmForce}
        title="Force finish the rotation"
        danger
        confirmWord="retire"
        actionLabel="Retire the old key"
        busy={finish.isPending}
        error={finish.error}
        body={
          <>
            {left === 1 ? '1 server still has' : `${left} servers still have`}{' '}
            only the old key. After this, esa cannot reach{' '}
            {left === 1 ? 'it' : 'them'} until you reinstall the helper on each
            one with a sudo login. Runs, polls, and alerts for{' '}
            {left === 1 ? 'that server' : 'those servers'} stop until then.
          </>
        }
        onConfirm={() => finish.mutate(true)}
        onClose={() => setConfirmForce(false)}
      />
    </div>
  )
}

function needsReauth(error: unknown) {
  return error instanceof ApiError && error.code === 'reauth_required'
}
