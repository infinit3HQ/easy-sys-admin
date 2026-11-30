import { createFileRoute } from '@tanstack/react-router'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import type { Schemas } from '@esa/api'
import { api, call } from '#/lib/api'
import { q } from '#/lib/queries'
import { When } from '#/components/time'
import {
  Empty,
  ErrorBanner,
  Loading,
  Notice,
  PageHeader,
  cn,
} from '#/components/kit'
import { Button } from '#/components/ui/button'
import { Card } from '#/components/ui/card'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '#/components/ui/table'
import { useRole } from './route'

export const Route = createFileRoute('/app/activity')({
  head: () => ({ meta: [{ title: 'Activity · easy-sys-admin' }] }),
  component: Activity,
})

const sourceStyle: Record<string, string> = {
  web: 'text-ink-2',
  api: 'text-amber',
  mcp: 'text-ok',
  system: 'text-muted-foreground',
}

const mismatchText: Record<Schemas['ActivityMismatch']['reason'], string> = {
  hash: 'This row was changed after it was written.',
  link: 'A row before this one was deleted or rewritten.',
  head: 'The newest rows of the log are missing.',
}

function ChainResult({ v }: { v: Schemas['ActivityVerification'] }) {
  const counts = (
    <>
      {v.checked} chained rows matched
      {v.chainStart && (
        <>
          , from <When iso={v.chainStart} />
        </>
      )}
      .
      {v.legacy > 0 &&
        ` ${v.legacy} older rows were written before the chain started and are not checked.`}
    </>
  )
  if (!v.ok && v.mismatch) {
    const m = v.mismatch
    return (
      <Notice
        tone="warn"
        title="The audit chain does not match"
        className="mb-4"
      >
        <p>
          {mismatchText[m.reason]} Row {m.id}
          {m.action ? ` (${m.action}` : ''}
          {m.action && m.createdAt ? ', ' : ''}
          {m.createdAt && <When iso={m.createdAt} />}
          {m.action ? ')' : ''}. {counts} Compare with your audit export to see
          what was there.
        </p>
      </Notice>
    )
  }
  return (
    <Notice
      tone={v.unchained > 0 ? 'warn' : 'ok'}
      title="The audit chain matches"
      className="mb-4"
    >
      <p>
        {counts}
        {v.unchained > 0 &&
          ` ${v.unchained} rows after the chain started have no hash. An older control plane writes these during an upgrade. Otherwise someone added them to the database.`}{' '}
        Someone with write access to the database could still rewrite the whole
        log. An audit export keeps a copy outside esa.
      </p>
    </Notice>
  )
}

function Activity() {
  const r = useQuery(q.activity())
  const { isOwner } = useRole()
  const verify = useMutation({
    mutationFn: () => call(api().GET('/activity/verify')),
  })
  const items = r.data?.items ?? []
  const [downloading, setDownloading] = useState(false)
  const [downloadError, setDownloadError] = useState<unknown>(null)
  async function download() {
    setDownloading(true)
    setDownloadError(null)
    try {
      const data = await call(
        api().GET('/activity', { params: { query: { limit: 5000 } } }),
      )
      const blob = new Blob([JSON.stringify(data.items, null, 2)], {
        type: 'application/json',
      })
      const a = document.createElement('a')
      a.href = URL.createObjectURL(blob)
      a.download = 'activity.json'
      a.click()
      URL.revokeObjectURL(a.href)
    } catch (e) {
      setDownloadError(e)
    } finally {
      setDownloading(false)
    }
  }
  return (
    <div>
      <PageHeader kicker="Audit log" title="Activity">
        {isOwner && (
          <Button
            size="sm"
            variant="outline"
            busy={verify.isPending}
            onClick={() => verify.mutate()}
          >
            Check the chain
          </Button>
        )}
        <Button
          size="sm"
          variant="outline"
          busy={downloading}
          onClick={() => void download()}
        >
          Download
        </Button>
      </PageHeader>
      {r.data && (
        <p className="mb-4 text-sm text-muted-foreground">
          {r.data.keptUntilDeletion
            ? 'Rows are kept until this account is deleted.'
            : `Rows older than ${r.data.retentionHours} hours are deleted.`}{' '}
          {r.data.holdUntil && (
            <>
              A hold stops deletion until <When iso={r.data.holdUntil} />.{' '}
            </>
          )}
          {r.data.earliest ? (
            <>
              The oldest row still here is <When iso={r.data.earliest} />.
            </>
          ) : (
            'There are no rows yet.'
          )}{' '}
          The download is the newest 5000 rows.
        </p>
      )}
      {verify.data && <ChainResult v={verify.data} />}
      {verify.error ? (
        <ErrorBanner error={verify.error} className="mb-4" />
      ) : null}
      {downloadError ? (
        <ErrorBanner error={downloadError} className="mb-4" />
      ) : null}
      {r.isLoading ? (
        <Loading />
      ) : r.error ? (
        <ErrorBanner error={r.error} />
      ) : items.length === 0 ? (
        <Empty title="Nothing yet" />
      ) : (
        <>
          <Card className="md:hidden">
            <ul className="divide-y divide-line/60 font-mono text-xs">
              {items.map((e) => (
                <li key={e.id} className="px-4 py-3">
                  <div className="flex items-baseline justify-between gap-3">
                    <span className="min-w-0 truncate text-ink">
                      {e.action}
                    </span>
                    <span
                      className={cn(
                        'shrink-0 text-[10px] uppercase',
                        sourceStyle[e.source],
                      )}
                    >
                      {e.source}
                    </span>
                  </div>
                  <div className="mt-1 truncate text-ink-2">{e.target}</div>
                  <div className="mt-1 flex items-baseline justify-between gap-3 text-[11px] text-muted-foreground">
                    <span className="truncate">{e.userName || '—'}</span>
                    <span className="shrink-0">
                      <When iso={e.createdAt} />
                    </span>
                  </div>
                  {Object.keys(e.detail).length > 0 && (
                    <div className="mt-1 line-clamp-2 text-[10px] break-all text-faint">
                      {JSON.stringify(e.detail)}
                    </div>
                  )}
                </li>
              ))}
            </ul>
          </Card>
          <Card className="hidden md:flex">
            <Table className="min-w-[720px] font-mono text-xs">
              <TableHeader>
                <TableRow>
                  {['When', 'Who', 'Via', 'What', 'On', 'Detail'].map(
                    (h, i) => (
                      <TableHead
                        key={h}
                        className={
                          i === 0 ? 'pl-4' : i === 5 ? 'pr-4' : undefined
                        }
                      >
                        {h}
                      </TableHead>
                    ),
                  )}
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((e) => (
                  <TableRow key={e.id} className="align-top">
                    <TableCell className="py-2 pl-4 whitespace-nowrap text-muted-foreground">
                      <When iso={e.createdAt} />
                    </TableCell>
                    <TableCell className="py-2 text-ink">
                      {e.userName || '—'}
                    </TableCell>
                    <TableCell
                      className={cn('py-2 uppercase', sourceStyle[e.source])}
                    >
                      {e.source}
                    </TableCell>
                    <TableCell className="py-2 text-ink">{e.action}</TableCell>
                    <TableCell className="py-2 text-ink-2">
                      {e.target}
                    </TableCell>
                    <TableCell
                      className="max-w-md truncate py-2 pr-4 text-faint"
                      title={JSON.stringify(e.detail)}
                    >
                      {Object.keys(e.detail).length
                        ? JSON.stringify(e.detail)
                        : ''}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Card>
        </>
      )}
    </div>
  )
}
