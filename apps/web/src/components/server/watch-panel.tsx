import { useQuery } from '@tanstack/react-query'
import type { DefenceSummary } from '@esa/api'
import { q } from '#/lib/queries'
import { ErrorBanner, Notice, Panel, cn } from '#/components/kit'
import { Ago } from '#/components/time'

const gapText: Record<string, string> = {
  containers: 'containers',
  'listening sockets': 'listening sockets',
  'ssh logins': 'SSH logins',
  'authorized keys': 'key files',
  'startup items': 'startup files',
  'compose files': 'compose files',
  'last check': 'anything, because the last check got no answer',
  'container events': 'Docker events',
  'key options': 'SSH key options',
  'saved firewall rules': 'saved firewall rules',
  crowdsec: 'CrowdSec',
  fail2ban: 'fail2ban',
  'ban lists': 'ban lists',
  'package sources': 'package sources',
  'setup pages': 'setup pages',
  'ssh key exchange': 'SSH key exchange',
}

/** The watch check: what would let someone take the server, read every 5 minutes. */
export function WatchPanel({ serverId }: { serverId: number }) {
  const result = useQuery(q.watch(serverId))
  const w = result.data
  const never = !w || new Date(w.attemptedAt).getFullYear() < 2000
  const gaps = (w?.gaps ?? []).filter((g) => g !== 'helper')
  return (
    <Panel title="Watch" className="xl:col-span-2">
      <p className="text-sm text-muted-foreground">
        Every 5 minutes, and right after a reboot, esa checks for services open
        to every address, containers that can reach the host, SSH logins with an
        unknown or new key, and new startup files. It goes by bind addresses. It
        cannot see a cloud firewall in front of the server.
      </p>
      <ErrorBanner error={result.error} />
      {result.isLoading ? (
        <p className="mt-3 text-sm">Loading the last check.</p>
      ) : never ? (
        <p className="mt-3 text-sm">
          No check yet. Nothing here is a clean result.
        </p>
      ) : !w.ready ? (
        <Notice tone="warn" className="mt-3">
          This helper is too old for the watch check. Reinstall it from the
          settings tab. Until then nothing below is known.
        </Notice>
      ) : (
        <>
          <p className="mt-3 text-xs text-muted-foreground">
            {w.stale ? 'Stale. Last read ' : 'Last read '}
            <Ago iso={w.checkedAt} /> · booted <Ago iso={w.bootTime} /> ·{' '}
            {w.keys} key {w.keys === 1 ? 'grant' : 'grants'} · {w.startupItems}{' '}
            startup files tracked
          </p>
          {gaps.length > 0 && (
            <p className="mt-1 text-xs text-warn">
              Not read this time: {gaps.map((g) => gapText[g] ?? g).join(', ')}.
              A missing finding is not a clean result.
            </p>
          )}
          <h3 className="mt-4 text-sm font-medium">Risky services</h3>
          {w.findings.length === 0 ? (
            <p className="mt-1 text-sm text-muted-foreground">
              {w.servicesRead && !w.stale
                ? 'None seen in the last check.'
                : 'Unknown. The last check could not read containers or sockets.'}
            </p>
          ) : (
            <ul className="mt-1 divide-y divide-line">
              {w.findings.map((f) => (
                <li key={f.subject} className="flex gap-3 py-2 text-sm">
                  <span
                    className={cn(
                      'w-16 shrink-0 text-xs uppercase',
                      f.severity === 'critical' ? 'text-fail' : 'text-warn',
                    )}
                  >
                    {f.severity}
                  </span>
                  <span className="min-w-0 break-words">
                    {f.message}.
                    {f.severity === 'critical' &&
                      ' esa will not reboot this server while this is open.'}
                  </span>
                </li>
              ))}
            </ul>
          )}
          <h3 className="mt-4 text-sm font-medium">
            Containers that can reach the host
          </h3>
          {w.containers.length === 0 ? (
            <p className="mt-1 text-sm text-muted-foreground">
              {gaps.includes('containers')
                ? 'Unknown. Docker did not answer.'
                : 'None seen in the last check.'}
            </p>
          ) : (
            <ul className="mt-1 divide-y divide-line">
              {w.containers.map((c) => (
                <li key={c.identity} className="py-2 text-sm">
                  <div className="flex flex-wrap items-baseline gap-x-3">
                    <span className="min-w-0 break-all font-mono text-xs">
                      {c.name}
                    </span>
                    <span className="break-all text-xs text-muted-foreground">
                      {c.image} · {c.state}
                      {c.compose ? ` · compose ${c.compose}` : ' · not compose'}
                    </span>
                  </div>
                  <p
                    className={cn(
                      'mt-1 break-words font-mono text-[11px]',
                      c.severity === 'critical' ? 'text-fail' : 'text-warn',
                    )}
                  >
                    {c.risks.join(', ')}
                  </p>
                </li>
              ))}
            </ul>
          )}
          <p className="mt-3 text-xs text-muted-foreground">
            The containers that were here at the first check sent no notice. A
            new one, or one whose settings change, does.
          </p>
          <h3 className="mt-4 text-sm font-medium">Compose files</h3>
          {w.compose.length === 0 ? (
            <p className="mt-1 text-sm text-muted-foreground">
              {w.composeRead
                ? `Nothing risky in the ${w.composeFiles} compose ${w.composeFiles === 1 ? 'file' : 'files'} read.`
                : 'Unknown. A compose file could not be read.'}
            </p>
          ) : (
            <ul className="mt-1 divide-y divide-line">
              {w.compose.map((f) => (
                <li key={f.subject} className="flex gap-3 py-2 text-sm">
                  <span
                    className={cn(
                      'w-16 shrink-0 text-xs uppercase',
                      f.severity === 'critical' ? 'text-fail' : 'text-warn',
                    )}
                  >
                    {f.severity}
                  </span>
                  <span className="min-w-0 break-words">{f.message}.</span>
                </li>
              ))}
            </ul>
          )}
          <p className="mt-3 text-xs text-muted-foreground">
            esa reads the compose files of running projects and the ones it
            finds in /opt, /srv, /root, /docker, /data and home directories. A
            critical issue opens an alert. A warning is shown here only. No
            value from a file leaves the server.
          </p>
          <Defences d={w.defences} />
        </>
      )}
    </Panel>
  )
}

/** The hourly check for protection that looks fine and is not working. */
function Defences({ d }: { d?: DefenceSummary }) {
  const never = !d || new Date(d.attemptedAt).getFullYear() < 2000
  const read = d && new Date(d.checkedAt).getFullYear() >= 2000
  const gaps = (d?.gaps ?? []).filter((g) => g !== 'helper')
  const rows = d
    ? [...d.unclaimed.map((f) => ({ ...f, code: 'unclaimed' })), ...d.findings]
    : []
  return (
    <>
      <h3 className="mt-4 text-sm font-medium">
        Defences that are not working
      </h3>
      {rows.length > 0 && (
        <ul className="mt-1 divide-y divide-line">
          {rows.map((f) => (
            <li key={f.subject} className="flex gap-3 py-2 text-sm">
              <span
                className={cn(
                  'w-16 shrink-0 text-xs uppercase',
                  f.severity === 'critical' ? 'text-fail' : 'text-warn',
                )}
              >
                {f.severity}
              </span>
              <span className="min-w-0 break-words">
                {f.message}.
                {f.severity === 'critical' &&
                  ' esa will not reboot this server while this is open.'}
              </span>
            </li>
          ))}
        </ul>
      )}
      {never ? (
        <p className="mt-1 text-sm text-muted-foreground">
          No hourly check yet. Nothing here is a clean result.
        </p>
      ) : !d.ready ? (
        <p className="mt-1 text-sm text-warn">
          This helper is too old for the hourly defences check. Reinstall it
          from the settings tab.
        </p>
      ) : (
        <>
          {rows.length === 0 && (
            <p className="mt-1 text-sm text-muted-foreground">
              {!read || d.stale
                ? 'Unknown. The hourly check has not been read lately.'
                : gaps.length > 0
                  ? 'None seen in the parts that were read.'
                  : 'None seen in the last hourly check.'}
            </p>
          )}
          <p className="mt-1 text-xs text-muted-foreground">
            {d.stale ? 'Stale. Last read ' : 'Last read '}
            <Ago iso={d.checkedAt} />
            {d.checked.length > 0 && ` · looked at ${d.checked.join(', ')}`}
          </p>
          {gaps.length > 0 && (
            <p className="mt-1 text-xs text-warn">
              Not read this time: {gaps.map((g) => gapText[g] ?? g).join(', ')}.
              A missing finding is not a clean result.
            </p>
          )}
          <KeyExchange kex={d.sshKex} />
        </>
      )}
      <p className="mt-3 text-xs text-muted-foreground">
        Once an hour esa checks for SSH keys whose options do not stop a
        command, saved firewall rules that will not load or differ from the live
        ones, CrowdSec or fail2ban running without reading or enforcing, bans on
        your own addresses, an sshd that accepts key exchange methods that are
        not post-quantum, packages and sources that get no updates, a logrotate
        error, and a Portainer setup page nobody has claimed. The watch check
        adds containers holding a Docker socket that Docker has replaced. A tool
        that is not installed has no finding. esa only reads and changes
        nothing.
      </p>
    </>
  )
}

/** What sshd accepts for key exchange, and what esa's own session got. */
function KeyExchange({ kex }: { kex?: DefenceSummary['sshKex'] }) {
  if (!kex) return null
  return (
    <div className="mt-3 text-sm">
      <h4 className="font-medium">SSH key exchange</h4>
      {kex.offered.length > 0 && (
        <p className="mt-1 break-words text-muted-foreground">
          {offeredText(kex.offered)}
        </p>
      )}
      {kex.session !== '' && (
        <p
          className={cn(
            'mt-1 break-words',
            kex.sessionPostQuantum ? 'text-muted-foreground' : 'text-warn',
          )}
        >
          {kex.sessionPostQuantum
            ? `The session esa used for this check negotiated ${kex.session}, which is post-quantum.`
            : `The session esa used for this check negotiated ${kex.session}, which is not post-quantum. It can be recorded now and decrypted later.`}
        </p>
      )}
    </div>
  )
}

/** ML-KEM and sntrup761 methods, each paired with a classical one. */
function isPostQuantum(method: string) {
  return method.startsWith('mlkem') || method.startsWith('sntrup')
}

function offeredText(offered: string[]) {
  const postQuantum = offered.filter(isPostQuantum)
  const others = offered.length - postQuantum.length
  if (postQuantum.length === 0) {
    return `sshd accepts ${offered.length} key exchange methods and none is post-quantum.`
  }
  if (others === 0) {
    return `sshd accepts only post-quantum methods: ${postQuantum.join(', ')}.`
  }
  return `sshd accepts ${postQuantum.join(', ')} and ${others} other ${
    others === 1 ? 'method that is' : 'methods that are'
  } not post-quantum.`
}
