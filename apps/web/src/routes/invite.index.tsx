import { Link, createFileRoute, useNavigate } from '@tanstack/react-router'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useEffect } from 'react'
import { UsersIcon } from 'lucide-react'
import { ApiError, api, call } from '#/lib/api'
import { q } from '#/lib/queries'
import { Until } from '#/components/time'
import { ErrorBanner, KeyValue, Loading, Notice } from '#/components/kit'
import { LinkShell, roleText, useSessionReset } from '#/components/org'
import { forgetLinkToken, useLinkToken } from '#/components/link-token'
import { Button } from '#/components/ui/button'

export const Route = createFileRoute('/invite/')({
  head: () => ({
    meta: [
      { title: 'Invite · easy-sys-admin' },
      { name: 'robots', content: 'noindex' },
    ],
  }),
  component: InvitePage,
})

function linkError(e: unknown): string {
  if (e instanceof ApiError && e.status === 404) {
    return 'This invite link is not valid. It may have been used, revoked, or it expired. Ask for a new one.'
  }
  return e instanceof Error ? e.message : 'The invite cannot be read.'
}

const missing =
  'This page needs the whole invite link. Open the link from the message again.'

function InvitePage() {
  const navigate = useNavigate()
  const reset = useSessionReset()
  const token = useLinkToken('invite')
  const me = useQuery(q.me())
  const unauthenticated =
    me.error instanceof ApiError && me.error.status === 401
  // Accepting needs a browser session. The token is already stored, so the
  // sign-in round trip does not carry it in a URL.
  useEffect(() => {
    if (unauthenticated) {
      void navigate({ to: '/login', search: { return_to: '/invite' } })
    }
  }, [unauthenticated, navigate])
  const invite = useQuery({
    ...q.invite(token ?? ''),
    enabled: !!token && me.isSuccess,
  })
  useEffect(() => {
    if (invite.error instanceof ApiError && invite.error.status === 404) {
      forgetLinkToken('invite')
    }
  }, [invite.error])
  const accept = useMutation({
    mutationFn: async (t: string) => {
      const m = await call(
        api().POST('/invites/accept', { body: { token: t } }),
      )
      forgetLinkToken('invite')
      // Accepting switches the session already; this also covers a member
      // who opens an invite to an organization they are in.
      await call(api().PUT('/me/account', { body: { accountId: m.id } }))
      return m
    },
    onSuccess: () => reset(() => navigate({ to: '/app/org' })),
  })

  const p = invite.data
  const signedIn = me.data && (
    <p className="font-mono text-[11px] text-muted-foreground">
      Signed in as {me.data.user.email}.
    </p>
  )

  return (
    <LinkShell
      kicker="Invite"
      title={p ? `Join ${p.teamName}` : 'Join an organization'}
    >
      {token === null ? (
        <>
          <ErrorBanner error={missing} />
          <Button asChild variant="outline" className="w-full">
            <Link to="/app">Go to the board</Link>
          </Button>
        </>
      ) : token === undefined || !me.data || invite.isLoading ? (
        me.error && !unauthenticated ? (
          <ErrorBanner error={me.error} />
        ) : (
          <Loading label="Reading the invite" />
        )
      ) : !p ? (
        <>
          <ErrorBanner error={linkError(invite.error)} />
          {signedIn}
          <Button asChild variant="outline" className="w-full">
            <Link to="/app">Go to the board</Link>
          </Button>
        </>
      ) : (
        <>
          <p className="text-sm text-ink-2">
            {p.invitedBy} invited you to the organization {p.teamName}.
          </p>
          <dl className="space-y-2">
            <KeyValue k="Role" v={p.role} />
            <KeyValue k="Expires" v={<Until iso={p.expiresAt} />} />
          </dl>
          <p className="text-xs text-muted-foreground">{roleText[p.role]}</p>
          {p.alreadyMember && (
            <Notice>
              You are already a member of {p.teamName}. The invite stays unused.
            </Notice>
          )}
          <ErrorBanner error={accept.error} />
          <Button
            size="lg"
            className="w-full"
            busy={accept.isPending}
            onClick={() => accept.mutate(token)}
          >
            <UsersIcon />{' '}
            {p.alreadyMember ? 'Open the organization' : 'Accept and join'}
          </Button>
          {signedIn}
        </>
      )}
    </LinkShell>
  )
}
