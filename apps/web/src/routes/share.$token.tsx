import { createFileRoute } from '@tanstack/react-router'
import { PathLinkRedirect } from '#/components/link-token'

// Share links issued before the token moved to the fragment. They keep
// working until they expire.
export const Route = createFileRoute('/share/$token')({
  head: () => ({
    meta: [
      { title: 'Shared group · easy-sys-admin' },
      { name: 'robots', content: 'noindex' },
    ],
  }),
  component: PathShare,
})

function PathShare() {
  const { token } = Route.useParams()
  return <PathLinkRedirect kind="share" token={token} />
}
