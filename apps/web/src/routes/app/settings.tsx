import { createFileRoute } from '@tanstack/react-router'
import {
  useMutation,
  useQuery,
  useQueryClient,
  useSuspenseQuery,
} from '@tanstack/react-query'
import { useState } from 'react'
import { KeyRoundIcon, LogOutIcon } from 'lucide-react'
import type { Scope } from '@esa/api'
import { api, call } from '#/lib/api'
import { siteOrigin } from '#/lib/origin'
import { q } from '#/lib/queries'
import { PricingDialog } from '#/components/pricing'
import { TwoFactorPanel } from '#/components/two-factor'
import { Ago } from '#/components/time'
import {
  Choice,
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
    </Panel>
  )
}
