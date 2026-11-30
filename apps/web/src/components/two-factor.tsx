import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { ShieldCheckIcon } from 'lucide-react'
import qrcode from 'qrcode-generator'
import { ApiError, api, call } from '#/lib/api'
import { q } from '#/lib/queries'
import { When } from '#/components/time'
import {
  CopyBlock,
  ErrorBanner,
  Field,
  Loading,
  Notice,
  Panel,
} from '#/components/kit'
import { Button } from '#/components/ui/button'
import { Input } from '#/components/ui/input'
import { Separator } from '#/components/ui/separator'

/** A QR code drawn as one SVG path, so it needs no image or canvas. */
export function QrCode({ value, label }: { value: string; label: string }) {
  const qr = qrcode(0, 'M')
  qr.addData(value)
  qr.make()
  const n = qr.getModuleCount()
  const quiet = 4
  let d = ''
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (qr.isDark(r, c)) d += `M${c + quiet} ${r + quiet}h1v1h-1z`
    }
  }
  const size = n + quiet * 2
  return (
    <svg
      role="img"
      aria-label={label}
      viewBox={`0 0 ${size} ${size}`}
      shapeRendering="crispEdges"
      className="size-48 shrink-0 rounded-md bg-white sm:size-56"
    >
      <path d={d} fill="#000" />
    </svg>
  )
}

/** A reauth_required error, with a way to sign in again. */
function CodeError({ error }: { error: unknown }) {
  if (!error) return null
  if (error instanceof ApiError && error.code === 'reauth_required') {
    return (
      <Notice tone="warn">
        {error.message}{' '}
        <a
          href="/login?return_to=%2Fapp%2Fsettings"
          className="underline underline-offset-4"
        >
          Sign in again
        </a>
      </Notice>
    )
  }
  return <ErrorBanner error={error} />
}

function RecoveryCodes({ codes }: { codes: Array<string> }) {
  return (
    <div className="space-y-3">
      <Notice tone="warn">
        Save these recovery codes now. esa stores only a hash of each and cannot
        show them again. Each code works once, in place of a code from your app.
      </Notice>
      <CopyBlock
        value={codes.join('\n')}
        label="recovery codes"
        className="lg:w-full"
      />
    </div>
  )
}

function CodeInput({
  value,
  onChange,
  recovery,
}: {
  value: string
  onChange: (v: string) => void
  recovery?: boolean
}) {
  return (
    <Field
      label={recovery ? 'Code' : 'Code from your app'}
      hint={
        recovery
          ? 'The 6 digits from your authenticator app, or an unused recovery code.'
          : 'The 6 digits your authenticator app shows now.'
      }
    >
      <Input
        name="code"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        autoComplete="one-time-code"
        inputMode={recovery ? 'text' : 'numeric'}
        autoCapitalize="off"
        spellCheck={false}
        maxLength={64}
        required
        className="font-mono sm:max-w-56"
      />
    </Field>
  )
}

/** Two-factor sign-in for the signed-in user: set up, turn off, recovery codes. */
export function TwoFactorPanel({ viaToken }: { viaToken: boolean }) {
  const qc = useQueryClient()
  const status = useQuery(q.twoFactor())
  const [setupCode, setSetupCode] = useState('')
  const [code, setCode] = useState('')
  const [codes, setCodes] = useState<Array<string> | null>(null)

  const refresh = async () => {
    await qc.invalidateQueries({ queryKey: ['two-factor'] })
    await qc.invalidateQueries({ queryKey: ['me'] })
  }
  const start = useMutation({
    mutationFn: () => call(api().POST('/me/two-factor/setup')),
    onSuccess: () => {
      setCodes(null)
      setSetupCode('')
    },
  })
  const confirm = useMutation({
    mutationFn: () =>
      call(
        api().POST('/me/two-factor/confirm', {
          body: { code: setupCode.trim() },
        }),
      ),
    onSuccess: async (r) => {
      setCodes(r.codes)
      start.reset()
      setSetupCode('')
      await refresh()
    },
  })
  const regenerate = useMutation({
    mutationFn: () =>
      call(
        api().POST('/me/two-factor/recovery-codes', {
          body: { code: code.trim() },
        }),
      ),
    onSuccess: async (r) => {
      setCodes(r.codes)
      setCode('')
      await refresh()
    },
  })
  const disable = useMutation({
    mutationFn: () =>
      call(
        api().POST('/me/two-factor/disable', { body: { code: code.trim() } }),
      ),
    onSuccess: async () => {
      setCodes(null)
      setCode('')
      await refresh()
    },
  })

  const st = status.data
  return (
    <Panel title="Two-factor sign-in">
      {status.isLoading ? (
        <Loading />
      ) : status.error ? (
        <ErrorBanner error={status.error} />
      ) : st?.enabled ? (
        <div className="space-y-4">
          <p className="flex items-center gap-2 text-sm text-ok">
            <ShieldCheckIcon className="size-4" aria-hidden /> On
            {st.enabledAt && (
              <span className="text-xs text-muted-foreground">
                since <When iso={st.enabledAt} />
              </span>
            )}
          </p>
          <p className="text-xs text-muted-foreground">
            Every sign-in asks for a code from your authenticator app after the
            password or provider step. You have{' '}
            <span className="num text-ink">{st.recoveryCodesLeft}</span> unused
            recovery {st.recoveryCodesLeft === 1 ? 'code' : 'codes'}.
          </p>
          {codes && <RecoveryCodes codes={codes} />}
          {!viaToken && (
            <>
              <Separator />
              <form
                className="space-y-3"
                onSubmit={(e) => {
                  e.preventDefault()
                  regenerate.mutate()
                }}
              >
                <CodeInput value={code} onChange={setCode} recovery />
                <p className="text-xs text-muted-foreground">
                  Both actions need a sign-in from the last 15 minutes.
                </p>
                <CodeError error={regenerate.error ?? disable.error} />
                <div className="flex flex-col gap-2 sm:flex-row">
                  <Button
                    type="submit"
                    variant="outline"
                    busy={regenerate.isPending}
                    disabled={!code.trim()}
                  >
                    Make new recovery codes
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    className="hover:text-fail"
                    busy={disable.isPending}
                    disabled={!code.trim()}
                    onClick={() => disable.mutate()}
                  >
                    Turn off
                  </Button>
                </div>
              </form>
            </>
          )}
        </div>
      ) : (
        <div className="space-y-4">
          <p className="text-xs text-muted-foreground">
            Off. With it on, every sign-in also asks for a code from an
            authenticator app on your phone, such as Aegis, Google
            Authenticator, or 1Password.
          </p>
          {codes && <RecoveryCodes codes={codes} />}
          {start.data ? (
            <form
              className="space-y-4"
              onSubmit={(e) => {
                e.preventDefault()
                confirm.mutate()
              }}
            >
              <div className="flex flex-col gap-4 sm:flex-row sm:items-start">
                <QrCode
                  value={start.data.uri}
                  label="QR code for your authenticator app"
                />
                <div className="min-w-0 space-y-2 text-xs text-muted-foreground">
                  <p>
                    Scan the code with your authenticator app. If you cannot
                    scan it, enter this key in the app instead.
                  </p>
                  <CopyBlock value={start.data.secret} label="setup key" />
                </div>
              </div>
              <CodeInput value={setupCode} onChange={setSetupCode} />
              <CodeError error={confirm.error} />
              <div className="flex flex-col gap-2 sm:flex-row">
                <Button
                  type="submit"
                  busy={confirm.isPending}
                  disabled={!setupCode.trim()}
                >
                  Turn on
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  onClick={() => {
                    start.reset()
                    confirm.reset()
                  }}
                >
                  Cancel
                </Button>
              </div>
            </form>
          ) : viaToken ? null : (
            <>
              <CodeError error={start.error} />
              <Button
                type="button"
                busy={start.isPending}
                className="w-full sm:w-auto"
                onClick={() => start.mutate()}
              >
                <ShieldCheckIcon /> Set up two-factor sign-in
              </Button>
            </>
          )}
        </div>
      )}
    </Panel>
  )
}
