import { useNavigate } from '@tanstack/react-router'
import { useEffect, useState } from 'react'
import { Loading } from '#/components/kit'
import { LinkShell } from '#/components/org'

// Invite and share links carry their token after the # of the URL, which a
// browser never sends to a server, so proxy access logs do not hold it. The
// page keeps the token in session storage for this tab only. That way it
// survives a detour through sign-in without travelling in a URL, and the
// address bar shows the bare page.

export type LinkKind = 'invite' | 'share'

const storageKey: Record<LinkKind, string> = {
  invite: 'esa.invite-token',
  share: 'esa.share-token',
}

function remember(kind: LinkKind, token: string) {
  try {
    sessionStorage.setItem(storageKey[kind], token)
  } catch {
    // Storage is off. The token still works until the page is left.
  }
}

function recall(kind: LinkKind): string | null {
  try {
    return sessionStorage.getItem(storageKey[kind])
  } catch {
    return null
  }
}

/** Drops the stored token once the link is used or known to be invalid. */
export function forgetLinkToken(kind: LinkKind) {
  try {
    sessionStorage.removeItem(storageKey[kind])
  } catch {
    // Nothing stored.
  }
}

/**
 * The token of the link this tab opened: undefined until the page has read
 * it in the browser, null when there is none. A token in the fragment is
 * stored and removed from the address bar.
 */
export function useLinkToken(kind: LinkKind): string | null | undefined {
  const navigate = useNavigate()
  const [token, setToken] = useState<string | null | undefined>(undefined)
  useEffect(() => {
    let fromHash = ''
    try {
      fromHash = decodeURIComponent(window.location.hash.slice(1))
    } catch {
      fromHash = ''
    }
    if (fromHash) {
      remember(kind, fromHash)
      void navigate({
        to: kind === 'invite' ? '/invite' : '/share',
        replace: true,
      })
    }
    setToken(fromHash || recall(kind))
  }, [kind, navigate])
  return token
}

/**
 * A link issued before tokens moved to the fragment, with the token in the
 * path. It still works until it expires: the token is stored and the page
 * moves to the bare address, which reads it from there.
 */
export function PathLinkRedirect({
  kind,
  token,
}: {
  kind: LinkKind
  token: string
}) {
  const navigate = useNavigate()
  useEffect(() => {
    remember(kind, token)
    void navigate({
      to: kind === 'invite' ? '/invite' : '/share',
      replace: true,
    })
  }, [kind, token, navigate])
  return (
    <LinkShell
      kicker={kind === 'invite' ? 'Invite' : 'Shared group'}
      title={kind === 'invite' ? 'Join an organization' : 'A shared group'}
    >
      <Loading label="Reading the link" />
    </LinkShell>
  )
}
