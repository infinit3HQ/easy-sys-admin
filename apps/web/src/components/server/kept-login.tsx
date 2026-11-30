import { useQuery } from '@tanstack/react-query'
import { q } from '#/lib/queries'
import { span } from '#/lib/format'
import { Notice } from '#/components/kit'

/** How long a kept login lasts on this install, in words. */
export function useKeptLoginTtl(): string {
  const seconds = useQuery(q.me()).data?.limits.keptLoginTtlSeconds
  return seconds ? span(seconds) : 'a set time'
}

/** Shown while "keep this login" is on. */
export function KeptLoginWarning({
  className,
  onSettingsTab = false,
}: {
  className?: string
  /** Leave out the pointer to the settings tab when already on it. */
  onSettingsTab?: boolean
}) {
  const ttl = useKeptLoginTtl()
  return (
    <Notice tone="warn" className={className}>
      A kept login lets anyone who has both the esa database and the master key
      (ESA_MASTER_KEY) act as root on this server. esa deletes it after {ttl}.{' '}
      {onSettingsTab
        ? 'You can delete it sooner here.'
        : "You can delete it sooner on the server's settings tab."}
    </Notice>
  )
}
