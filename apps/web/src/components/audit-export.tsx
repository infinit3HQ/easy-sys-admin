import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import type { Schemas } from '@esa/api'
import { api, call } from '#/lib/api'
import { q } from '#/lib/queries'
import { Ago, When } from '#/components/time'
import {
  Choice,
  ConfirmDialog,
  CopyBlock,
  ErrorBanner,
  Field,
  Notice,
  Panel,
} from '#/components/kit'
import { Badge } from '#/components/ui/badge'
import { Button } from '#/components/ui/button'
import { Input } from '#/components/ui/input'
import { Separator } from '#/components/ui/separator'

type Kind = Schemas['AuditSinkKind']
type Sink = Schemas['AuditSink']

const kindOptions = [
  { value: 'webhook', label: 'Signed webhook (HTTPS)' },
  { value: 'syslog', label: 'Syslog over TLS' },
]

// Owners only. The page hides this for others; the API refuses them anyway.
export function AuditExport() {
  const qc = useQueryClient()
  const sinks = useQuery(q.auditSinks())
  const [kind, setKind] = useState<Kind>('webhook')
  const [name, setName] = useState('')
  const [url, setUrl] = useState('')
  const [host, setHost] = useState('')
  const [port, setPort] = useState('6514')
  const [secret, setSecret] = useState<string | null>(null)
  const [removing, setRemoving] = useState<Sink | null>(null)
  const refresh = () => qc.invalidateQueries({ queryKey: ['audit-sinks'] })

  const create = useMutation({
    mutationFn: () =>
      call(
        api().POST('/audit-sinks', {
          body:
            kind === 'webhook'
              ? { name, kind, url }
              : { name, kind, host, port: Number(port) || undefined },
        }),
      ),
    onSuccess: (r) => {
      setSecret(r.secret ?? null)
      setName('')
      setUrl('')
      setHost('')
      return refresh()
    },
  })
  const update = useMutation({
    mutationFn: (v: {
      id: number
      enabled?: boolean
      rotateSecret?: boolean
    }) =>
      call(
        api().PATCH('/audit-sinks/{sinkId}', {
          params: { path: { sinkId: v.id } },
          body: { enabled: v.enabled, rotateSecret: v.rotateSecret },
        }),
      ),
    onSuccess: (r) => {
      if (r.secret) setSecret(r.secret)
      return refresh()
    },
  })
  const remove = useMutation({
    mutationFn: (id: number) =>
      call(
        api().DELETE('/audit-sinks/{sinkId}', {
          params: { path: { sinkId: id } },
        }),
      ),
    onSuccess: () => {
      setRemoving(null)
      return refresh()
    },
  })
  const list = sinks.data?.items ?? []

  return (
    <Panel title="Audit export" className="mt-6">
      <p className="mb-4 text-sm text-muted-foreground">
        esa sends every audit row of this space, with its hash, to a place
        outside esa. A copy there shows what the log held, even if someone later
        rewrites the database. Delivery starts with the oldest row still kept
        and may send a row twice. At most 5 destinations.
      </p>
      {secret && (
        <div className="mb-6 space-y-3">
          <Notice tone="warn">
            Copy the signing secret now. esa cannot show it again. Check
            X-Esa-Signature, the HMAC-SHA256 of X-Esa-Timestamp, a dot, and the
            body.
          </Notice>
          <CopyBlock value={secret} />
        </div>
      )}
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault()
          create.mutate()
        }}
      >
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Name">
            <Input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="siem"
              required
            />
          </Field>
          <Field label="Kind">
            <Choice
              value={kind}
              onChange={(v) => setKind(v as Kind)}
              options={kindOptions}
            />
          </Field>
        </div>
        {kind === 'webhook' ? (
          <Field label="URL" hint="https only. esa adds a signature header.">
            <Input
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://logs.example.com/esa"
              required
            />
          </Field>
        ) : (
          <div className="grid gap-4 sm:grid-cols-[2fr_1fr]">
            <Field
              label="Host"
              hint="TLS only, checked against the system's trusted roots."
            >
              <Input
                value={host}
                onChange={(e) => setHost(e.target.value)}
                placeholder="syslog.example.com"
                required
              />
            </Field>
            <Field label="Port">
              <Input
                value={port}
                onChange={(e) => setPort(e.target.value)}
                inputMode="numeric"
              />
            </Field>
          </div>
        )}
        <ErrorBanner error={create.error} />
        <Button
          type="submit"
          busy={create.isPending}
          className="w-full sm:w-auto"
        >
          Add destination
        </Button>
      </form>
      {sinks.error ? (
        <ErrorBanner error={sinks.error} className="mt-4" />
      ) : null}
      <ErrorBanner error={update.error} className="mt-4" />
      {list.length > 0 && (
        <>
          <Separator className="my-5" />
          <ul className="space-y-4">
            {list.map((s) => (
              <li key={s.id} className="space-y-1 font-mono text-xs">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <span className={s.enabled ? 'text-ink' : 'text-faint'}>
                    {s.name}
                  </span>
                  <Badge variant="outline">{s.kind}</Badge>
                  <span className="min-w-0 truncate text-ink-2">
                    {s.target}
                  </span>
                  <span className="ml-auto flex flex-wrap items-center gap-1">
                    <Button
                      size="xs"
                      variant="ghost"
                      busy={update.isPending && update.variables.id === s.id}
                      onClick={() =>
                        update.mutate({ id: s.id, enabled: !s.enabled })
                      }
                    >
                      {s.enabled ? 'turn off' : 'turn on'}
                    </Button>
                    {s.kind === 'webhook' && (
                      <Button
                        size="xs"
                        variant="ghost"
                        onClick={() =>
                          update.mutate({ id: s.id, rotateSecret: true })
                        }
                      >
                        new secret
                      </Button>
                    )}
                    <Button
                      size="xs"
                      variant="ghost"
                      className="hover:text-fail"
                      onClick={() => setRemoving(s)}
                    >
                      delete
                    </Button>
                  </span>
                </div>
                <div className="text-faint">
                  {s.lastDeliveredAt ? (
                    <>
                      last delivered <Ago iso={s.lastDeliveredAt} />
                    </>
                  ) : (
                    'nothing delivered yet'
                  )}
                  {' · '}
                  {s.pending} waiting
                  {!s.enabled && ' · off'}
                </div>
                {s.lastError && (
                  <div className="text-fail">
                    {s.lastError}
                    {s.failures > 1 && ` (${s.failures} failures in a row)`}
                    {s.nextAttemptAt && (
                      <>
                        {' · next try '}
                        <When iso={s.nextAttemptAt} />
                      </>
                    )}
                  </div>
                )}
              </li>
            ))}
          </ul>
        </>
      )}
      <ConfirmDialog
        open={removing !== null}
        title="Delete this destination?"
        body="esa stops sending audit rows to it. Rows already sent stay there."
        actionLabel="Delete"
        danger
        busy={remove.isPending}
        error={remove.error}
        onConfirm={() => removing && remove.mutate(removing.id)}
        onClose={() => setRemoving(null)}
      />
    </Panel>
  )
}
