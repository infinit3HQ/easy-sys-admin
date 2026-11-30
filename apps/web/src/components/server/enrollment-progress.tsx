import { useQuery } from '@tanstack/react-query'
import { q } from '#/lib/queries'
import { ErrorBanner } from '#/components/kit'

export function EnrollmentProgress({
  serverId,
  expiresAt,
}: {
  serverId: number
  expiresAt?: string
}) {
  const result = useQuery(q.server(serverId))
  const s = result.data?.server
  let title = 'Checking enrollment'
  let detail = 'Reading the current server status.'
  if (s?.hostKeyMismatch) {
    title = 'Host key changed'
    detail = 'Open the server page to review the fingerprint.'
  } else if (s?.lastSeenAt) {
    title = 'First status report received'
    detail = 'Open the status tab to see CPU, memory and disk usage.'
  } else if (s?.connection === 'outbound' && !result.data?.agentSeenAt) {
    title = 'Waiting for the outbound agent'
    detail = 'Install and start the agent on the server.'
  } else if (s?.enrollment === 'ready') {
    title = 'Connected. Waiting for the first status report.'
    detail = s.lastError || 'The control plane normally checks within a minute.'
  } else if (s && expiresAt && Date.parse(expiresAt) <= result.dataUpdatedAt) {
    title = 'Enrollment command expired'
    detail = 'Open the server page to get a new command.'
  } else if (s) {
    title = 'Waiting for enrollment'
    detail =
      'Run the one-time command on the server. This status updates automatically.'
  }
  return (
    <div
      className="my-4 rounded-md border border-line p-4"
      role="status"
      aria-live="polite"
    >
      <p className="font-semibold text-ink">{title}</p>
      <p className="mt-1 text-sm text-ink-2">{detail}</p>
      <ErrorBanner error={result.error} />
    </div>
  )
}
