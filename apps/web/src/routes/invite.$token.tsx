import { createFileRoute } from '@tanstack/react-router'
import { PathLinkRedirect } from '#/components/link-token'

// Invite links issued before the token moved to the fragment. They keep
// working until they expire.
export const Route = createFileRoute('/invite/$token')({
  head: () => ({
    meta: [
      { title: 'Invite · easy-sys-admin' },
      { name: 'robots', content: 'noindex' },
    ],
  }),
  component: PathInvite,
})

function PathInvite() {
  const { token } = Route.useParams()
  return <PathLinkRedirect kind="invite" token={token} />
}
