import { Link, createFileRoute, useNavigate } from '@tanstack/react-router'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { LayersIcon, PlusIcon } from 'lucide-react'
import { ApiError, api, call } from '#/lib/api'
import { q } from '#/lib/queries'
import { plural } from '#/lib/format'
import { Until } from '#/components/time'
import {
  Choice,
  ErrorBanner,
  Field,
  KeyValue,
  Loading,
  Notice,
} from '#/components/kit'
import { LinkShell, useSessionReset } from '#/components/org'
import { forgetLinkToken, useLinkToken } from '#/components/link-token'
import { Button } from '#/components/ui/button'

export const Route = createFileRoute('/share/')({
  head: () => ({
    meta: [
      { title: 'Shared group · easy-sys-admin' },
      { name: 'robots', content: 'noindex' },
    ],
  }),
  component: SharePage,
})

const accessText = {
  view: 'Your organization sees its servers, metrics, runs, and alerts.',
  operate:
    'Your organization sees its servers. Your owners and admins, and teams that hold the group, can also start runs, act on services and containers, and read logs.',
} as const

function linkError(e: unknown): string {
  if (e instanceof ApiError && e.status === 404) {
    return 'This share link is not valid. It may have been used, revoked, or it expired. Ask for a new one.'
  }
  return e instanceof Error ? e.message : 'The share link cannot be read.'
}

const missing =
  'This page needs the whole share link. Open the link from the message again.'

function SharePage() {
  const navigate = useNavigate()
  const reset = useSessionReset()
  const token = useLinkToken('share')
  const me = useQuery(q.me())
  const unauthenticated =
    me.error instanceof ApiError && me.error.status === 401
  // Accepting needs a browser session. The token is already stored, so the
  // sign-in round trip does not carry it in a URL.
  useEffect(() => {
    if (unauthenticated) {
      void navigate({ to: '/login', search: { return_to: '/share' } })
    }
  }, [unauthenticated, navigate])
  const preview = useQuery({
    ...q.sharePreview(token ?? ''),
    enabled: !!token && me.isSuccess,
  })
  useEffect(() => {
    if (preview.error instanceof ApiError && preview.error.status === 404) {
      forgetLinkToken('share')
    }
  }, [preview.error])
  const p = preview.data
  const [picked, setPicked] = useState<string | null>(null)
  // One organization to pick from: pick it.
  const teamId =
    picked ?? (p?.teams.length === 1 ? String(p.teams[0]?.id) : null)

  const accept = useMutation({
    mutationFn: async ({ id, t }: { id: number; t: string }) => {
      const share = await call(
        api().POST('/shares/accept', { body: { token: t, teamId: id } }),
      )
      forgetLinkToken('share')
      await call(api().PUT('/me/account', { body: { accountId: id } }))
      return share
    },
    onSuccess: (share) =>
      reset(() =>
        navigate({
          to: '/app/groups/$groupId',
          params: { groupId: share.groupId },
        }),
      ),
  })

  return (
    <LinkShell kicker="Shared group" title={p ? p.groupName : 'A shared group'}>
      {token === null ? (
        <>
          <ErrorBanner error={missing} />
          <Button asChild variant="outline" className="w-full">
            <Link to="/app">Go to the board</Link>
          </Button>
        </>
      ) : token === undefined || !me.data || preview.isLoading ? (
        me.error && !unauthenticated ? (
          <ErrorBanner error={me.error} />
        ) : (
          <Loading label="Reading the link" />
        )
      ) : !p ? (
        <>
          <ErrorBanner error={linkError(preview.error)} />
          <Button asChild variant="outline" className="w-full">
            <Link to="/app">Go to the board</Link>
          </Button>
        </>
      ) : (
        <>
          <p className="text-sm text-ink-2">
            {p.ownerTeam} shares this group and its servers with one of your
            organizations.
          </p>
          <dl className="space-y-2">
            <KeyValue k="Owner" v={p.ownerTeam} />
            <KeyValue k="Access" v={p.access} />
            <KeyValue k="Servers" v={plural(p.serverCount, 'server')} />
            <KeyValue k="Expires" v={<Until iso={p.expiresAt} />} />
          </dl>
          <p className="text-xs text-muted-foreground">
            {accessText[p.access]} {p.ownerTeam} keeps the settings, schedules,
            and SSH key.
          </p>
          {p.teams.length === 0 ? (
            <>
              <Notice tone="warn">
                To accept it, you need to be an owner or admin of an
                organization other than {p.ownerTeam}. A personal space cannot
                receive shared groups. Create an organization, then open this
                link again.
              </Notice>
              <Button asChild variant="outline" className="w-full">
                <Link to="/app/org">
                  <PlusIcon /> Create an organization
                </Link>
              </Button>
            </>
          ) : (
            <form
              className="space-y-4"
              onSubmit={(e) => {
                e.preventDefault()
                if (teamId) accept.mutate({ id: Number(teamId), t: token })
              }}
            >
              <Field label="Add it to">
                <Choice
                  placeholder="Pick an organization"
                  value={teamId ?? ''}
                  onChange={setPicked}
                  options={p.teams.map((t) => ({
                    value: String(t.id),
                    label: `${t.name} · ${t.role}`,
                  }))}
                />
              </Field>
              <ErrorBanner error={accept.error} />
              <Button
                type="submit"
                size="lg"
                className="w-full"
                disabled={!teamId}
                busy={accept.isPending}
              >
                <LayersIcon /> Add the group
              </Button>
            </form>
          )}
          <p className="font-mono text-[11px] text-muted-foreground">
            Signed in as {me.data.user.email}.
          </p>
        </>
      )}
    </LinkShell>
  )
}
