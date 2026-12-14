import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fileURLToPath } from 'node:url'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync } from 'node:fs'
import { readFile, rm, stat } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import pino from 'pino'
import { join } from 'node:path'
import { eq } from 'drizzle-orm'
import { openDatabase, type Db } from '../../db/client'
import { sites } from '../../db/schema'
import { createSiteCipher } from '../../domain/headerCipher'
import { logger } from '../../lib/logger'
import { createScan } from '../scanService'
import { createSite, loadSiteWithHeaders, type SiteServiceDeps } from '../siteService'
import {
  createTokenRefresher,
  fetchTokenRefresh,
  refreshSiteToken,
  requestTokenRefresh,
  type TokenRefreshResultEvent,
  type TokenRefreshSend,
} from '../tokenRefresher'
import { SiteInputSchema } from '#shared/schemas/site'
import { TokenRefreshConfigSchema } from '#shared/schemas/tokenRefresh'

const migrationsFolder = fileURLToPath(new URL('../../db/migrations', import.meta.url))
const config = TokenRefreshConfigSchema.parse({ path: 'api:/auth/refresh' })
const siteBase = { frontBaseUrl: 'http://localhost:3000', apiBaseUrl: 'http://localhost:8080' }

function jwt(expSeconds: number): string {
  const part = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url')
  return `${part({ alg: 'none' })}.${part({ exp: expSeconds })}.`
}

const ok = (json: unknown): TokenRefreshSend => vi.fn(async () => ({ status: 200, json }))

describe('requestTokenRefresh', () => {
  const signal = new AbortController().signal

  it('POSTs the refresh token to the site path with every header but the refreshed one', async () => {
    const send = ok({ accessToken: 'at-2', refreshToken: 'rt-2' })
    const out = await requestTokenRefresh({
      site: siteBase,
      config,
      refreshToken: 'rt-1',
      headers: [
        { name: 'authorization', value: 'Bearer expired' },
        { name: 'Cookie', value: 'sid=1' },
      ],
      send,
      signal,
    })
    expect(out).toEqual({
      ok: true,
      status: 200,
      header: { name: 'Authorization', value: 'Bearer at-2' },
      refreshToken: 'rt-2',
    })
    expect(send).toHaveBeenCalledWith(
      'http://localhost:8080/auth/refresh',
      '{"refreshToken":"rt-1"}',
      [{ name: 'Cookie', value: 'sid=1' }],
      expect.any(AbortSignal),
    )
  })

  it('reports a non-2xx answer with a runbook, without the token', async () => {
    const out = await requestTokenRefresh({
      site: siteBase,
      config,
      refreshToken: 'rt-secret',
      headers: [],
      send: vi.fn(async () => ({ status: 401, json: { error: 'invalid' } })),
      signal,
    })
    expect(out).toMatchObject({ ok: false, status: 401 })
    expect(!out.ok && out.error).toContain('answered 401')
    expect(!out.ok && out.error).toContain('Edit site → Authentication')
    expect(JSON.stringify(out)).not.toContain('rt-secret')
  })

  it('reports no answer and a bad answer', async () => {
    const thrown = await requestTokenRefresh({
      site: siteBase,
      config,
      refreshToken: 'rt',
      headers: [],
      send: vi.fn(async () => {
        throw new Error('ECONNREFUSED')
      }),
      signal,
    })
    expect(thrown).toMatchObject({ ok: false, status: null })
    expect(!thrown.ok && thrown.error).toContain('ECONNREFUSED')

    const bad = await requestTokenRefresh({
      site: siteBase,
      config,
      refreshToken: 'rt',
      headers: [],
      send: ok({ token: 'x' }),
      signal,
    })
    expect(!bad.ok && bad.error).toContain('"accessToken"')
  })

  it('refuses an api: path without an API base URL before sending', async () => {
    const send = ok({})
    const out = await requestTokenRefresh({
      site: { ...siteBase, apiBaseUrl: null },
      config,
      refreshToken: 'rt',
      headers: [],
      send,
      signal,
    })
    expect(out.ok).toBe(false)
    expect(send).not.toHaveBeenCalled()
  })
})

describe('fetchTokenRefresh', () => {
  let server: Server
  let url: string
  let seen: { method?: string; contentType?: string; body: string; auth?: string }

  beforeEach(async () => {
    seen = { body: '' }
    server = createServer((req, res) => {
      let body = ''
      req.on('data', (c: Buffer) => (body += c.toString()))
      req.on('end', () => {
        seen = {
          method: req.method,
          contentType: req.headers['content-type'],
          body,
          auth: req.headers.authorization,
        }
        if (req.url === '/redirect') {
          res.writeHead(302, { location: '/login' }).end()
          return
        }
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ accessToken: 'at-new' }))
      })
    })
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r))
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}` // AddressInfo: listen() on a TCP port
  })
  afterEach(() => new Promise<void>((r) => server.close(() => r())))

  it('sends a JSON POST and parses the JSON answer', async () => {
    const answer = await fetchTokenRefresh(undefined)(
      `${url}/auth/refresh`,
      '{"refreshToken":"rt"}',
      [{ name: 'X-Tenant', value: 't1' }],
      AbortSignal.timeout(5_000),
    )
    expect(answer).toEqual({ status: 200, json: { accessToken: 'at-new' } })
    expect(seen).toMatchObject({
      method: 'POST',
      contentType: 'application/json',
      body: '{"refreshToken":"rt"}',
    })
  })

  it('does not follow a redirect', async () => {
    const answer = await fetchTokenRefresh(undefined)(
      `${url}/redirect`,
      '{}',
      [],
      AbortSignal.timeout(5_000),
    )
    expect(answer.status).toBe(302)
    expect(answer.json).toBeUndefined()
  })
})

describe('createTokenRefresher', () => {
  const now = new Date('2026-01-01T00:00:00Z')
  const nowSec = now.getTime() / 1000
  let dir: string

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'sakuda-refresher-'))
  })
  afterEach(async () => {
    vi.useRealTimers()
    await rm(dir, { recursive: true, force: true })
  })

  function site(overrides: Partial<Parameters<typeof createTokenRefresher>[0]['site']> = {}) {
    const parsed = SiteInputSchema.parse({ name: 's', ...siteBase })
    return {
      ...parsed,
      id: 'site-1',
      headerNames: ['Authorization', 'Cookie'],
      browserStorageNames: [],
      requestShapes: {},
      secretExpiries: {},
      requiresConfirmation: false,
      createdAt: '',
      updatedAt: '',
      hasRefreshToken: true,
      tokenRefresh: config,
      refreshToken: 'rt-1',
      headers: [
        { name: 'Authorization', value: 'Bearer old' },
        { name: 'Cookie', value: 'sid=1' },
      ],
      browserStorage: [],
      ...overrides,
    }
  }

  function make(send: TokenRefreshSend, overrides = {}) {
    const persist = vi.fn(() => true)
    const events: TokenRefreshResultEvent[] = []
    const refresher = createTokenRefresher({
      site: site(overrides),
      send,
      persist,
      logger,
      now: () => now,
      onResult: (e) => events.push(e),
    })
    return { refresher, persist, events }
  }

  it('is null without a config or a refresh token', () => {
    expect(make(ok({}), { tokenRefresh: null }).refresher).toBeNull()
    expect(make(ok({}), { refreshToken: null }).refresher).toBeNull()
  })

  it('swaps the header, keeps the others, persists and reports', async () => {
    const { refresher, persist, events } = make(ok({ accessToken: 'at-2', refreshToken: 'rt-2' }))
    expect(await refresher?.refresh('scan-start')).toBe(true)
    expect(refresher?.headers()).toEqual([
      { name: 'Authorization', value: 'Bearer at-2' },
      { name: 'Cookie', value: 'sid=1' },
    ])
    expect(persist).toHaveBeenCalledWith({
      header: { name: 'Authorization', value: 'Bearer at-2' },
      refreshToken: 'rt-2',
    })
    expect(events).toEqual([{ reason: 'scan-start', ok: true }])
    await refresher?.stop()
  })

  it('sends the rotated refresh token next time', async () => {
    let i = 0
    const send = vi.fn<TokenRefreshSend>(async () => {
      i++
      return { status: 200, json: { accessToken: `at-${i}`, refreshToken: `rt-${i + 1}` } }
    })
    const { refresher } = make(send)
    await refresher?.refresh('scan-start')
    await refresher?.refresh('engine-start')
    expect(send.mock.calls.map((c) => c[1])).toEqual([
      '{"refreshToken":"rt-1"}',
      '{"refreshToken":"rt-2"}',
    ])
    await refresher?.stop()
  })

  it('shares one request between concurrent callers', async () => {
    let release!: () => void
    const send = vi.fn<TokenRefreshSend>(
      () =>
        new Promise((resolve) => {
          release = () => resolve({ status: 200, json: { accessToken: 'at' } })
        }),
    )
    const { refresher } = make(send)
    const a = refresher?.refresh('engine-start')
    const b = refresher?.refresh('login-rejected')
    await vi.waitFor(() => expect(send).toHaveBeenCalledTimes(1))
    release()
    expect(await Promise.all([a, b])).toEqual([true, true])
    expect(send).toHaveBeenCalledTimes(1)
    await refresher?.stop()
  })

  it('keeps the old headers on a failure and reports it', async () => {
    const { refresher, persist, events } = make(vi.fn(async () => ({ status: 400, json: {} })))
    expect(await refresher?.refresh('engine-start')).toBe(false)
    expect(refresher?.headers()[0]).toEqual({ name: 'Authorization', value: 'Bearer old' })
    expect(persist).not.toHaveBeenCalled()
    expect(events[0]).toMatchObject({ reason: 'engine-start', ok: false })
    expect(events[0]?.error).toContain('answered 400')
    await refresher?.stop()
  })

  it('still uses the new token when persisting fails', async () => {
    const send = ok({ accessToken: 'at-2' })
    const refresher = createTokenRefresher({
      site: site(),
      send,
      persist: () => {
        throw new Error('database is locked')
      },
      logger,
      now: () => now,
      onResult: () => {},
    })
    expect(await refresher?.refresh('scan-start')).toBe(true)
    expect(refresher?.headers()[0]?.value).toBe('Bearer at-2')
    await refresher?.stop()
  })

  it('logs an error when the site no longer takes the refreshed tokens', async () => {
    const lines: string[] = []
    const captured = pino({ level: 'info' }, { write: (line: string) => void lines.push(line) })
    const refresher = createTokenRefresher({
      site: site(),
      send: ok({ accessToken: 'at-2', refreshToken: 'rt-2' }),
      persist: () => false,
      logger: captured,
      now: () => now,
      onResult: () => {},
    })
    expect(await refresher?.refresh('scan-start')).toBe(true)
    expect(refresher?.headers()[0]?.value).toBe('Bearer at-2')
    // as: pino writes one JSON object per line with these two fields.
    const errors = lines.map((l) => JSON.parse(l) as { level: number; msg: string })
    expect(errors.filter((e) => e.level === 50).map((e) => e.msg)).toEqual([
      expect.stringContaining('not stored'),
    ])
    expect(lines.join('\n')).not.toContain('rt-2')
    await refresher?.stop()
  })

  it('refreshes on its own shortly before a JWT access token expires', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    const send = vi.fn<TokenRefreshSend>(async () => ({
      status: 200,
      json: { accessToken: jwt(nowSec + 3_600) },
    }))
    const { refresher, events } = make(send, {
      headers: [{ name: 'Authorization', value: `Bearer ${jwt(nowSec + 300)}` }],
    })
    await vi.advanceTimersByTimeAsync(300_000 - 60_000 - 1)
    expect(send).not.toHaveBeenCalled()
    await vi.advanceTimersByTimeAsync(1)
    expect(send).toHaveBeenCalledTimes(1)
    expect(events).toEqual([{ reason: 'expiring', ok: true }])
    await refresher?.stop()
  })

  it('does not retry in a loop after a proactive refresh fails', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    const send = vi.fn<TokenRefreshSend>(async () => ({ status: 500, json: null }))
    const { refresher } = make(send, {
      headers: [{ name: 'Authorization', value: `Bearer ${jwt(nowSec - 10)}` }],
    })
    await vi.advanceTimersByTimeAsync(60_000)
    expect(send).toHaveBeenCalledTimes(1)
    await refresher?.stop()
  })

  it('keeps a live header file current (0600) and removes it on release', async () => {
    let i = 0
    const send = vi.fn<TokenRefreshSend>(async () => ({
      status: 200,
      json: { accessToken: `at-${++i}` },
    }))
    const { refresher } = make(send)
    const path = join(dir, 'zap', 'live-auth.json')
    const release = await refresher!.liveHeaderFile(path)
    expect(JSON.parse(await readFile(path, 'utf8'))).toEqual({
      name: 'Authorization',
      value: 'Bearer old',
    })
    expect((await stat(path)).mode & 0o777).toBe(0o600)
    await refresher?.refresh('expiring')
    expect(JSON.parse(await readFile(path, 'utf8')).value).toBe('Bearer at-1')
    await release()
    await expect(stat(path)).rejects.toThrow()
    await refresher?.refresh('expiring')
    await expect(stat(path)).rejects.toThrow()
    await refresher?.stop()
  })

  it('treats a header saved in other letter case as the refreshed one', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    const send = vi.fn<TokenRefreshSend>(async () => ({
      status: 200,
      json: { accessToken: 'at-2' },
    }))
    const { refresher } = make(send, {
      headers: [
        { name: 'authorization', value: `Bearer ${jwt(nowSec + 300)}` },
        { name: 'Cookie', value: 'sid=1' },
      ],
    })
    // The live file starts from the saved header, whatever its case.
    const path = join(dir, 'zap', 'live-auth.json')
    const release = await refresher!.liveHeaderFile(path)
    expect(JSON.parse(await readFile(path, 'utf8')).value).toBe(`Bearer ${jwt(nowSec + 300)}`)
    // The proactive refresh is scheduled from that header's expiry.
    await vi.advanceTimersByTimeAsync(300_000 - 60_000)
    expect(send).toHaveBeenCalledTimes(1)
    // And the refreshed header replaces it rather than sitting next to it.
    expect(refresher?.headers()).toEqual([
      { name: 'Authorization', value: 'Bearer at-2' },
      { name: 'Cookie', value: 'sid=1' },
    ])
    await release()
    await refresher?.stop()
  })

  it('stops refreshing once stopped', async () => {
    const send = ok({ accessToken: 'at' })
    const { refresher } = make(send)
    await refresher?.stop()
    expect(await refresher?.refresh('engine-start')).toBe(false)
    expect(send).not.toHaveBeenCalled()
  })
})

describe('refreshSiteToken', () => {
  let db: Db
  let deps: SiteServiceDeps

  beforeEach(() => {
    db = openDatabase({ file: ':memory:', migrationsFolder })
    deps = {
      db,
      cipher: createSiteCipher(randomBytes(32).toString('base64')),
      now: () => new Date('2026-01-01T00:00:00Z'),
      id: randomUUID,
    }
  })

  const withRefresh = SiteInputSchema.parse({
    name: 's',
    ...siteBase,
    headers: [{ name: 'Authorization', value: 'Bearer old' }],
    tokenRefresh: { path: 'api:/auth/refresh' },
    refreshToken: 'rt-1',
  })

  it('refreshes with the saved settings and stores the new tokens', async () => {
    const site = createSite(deps, withRefresh)
    const result = await refreshSiteToken(
      { site: deps, send: ok({ accessToken: 'at-2', refreshToken: 'rt-2' }), logger },
      site.id,
    )
    expect(result).toMatchObject({ ok: true, status: 200, refreshTokenRotated: true })
    expect(JSON.stringify(result)).not.toContain('at-2')
    const stored = loadSiteWithHeaders(deps, site.id)
    expect(stored?.headers).toEqual([{ name: 'Authorization', value: 'Bearer at-2' }])
    expect(stored?.refreshToken).toBe('rt-2')
  })

  it('does not answer success when the refreshed tokens could not be stored', async () => {
    const site = createSite(deps, withRefresh)
    // The token refresh settings are removed while the request is out.
    const send = vi.fn<TokenRefreshSend>(async () => {
      db.update(sites).set({ tokenRefresh: null }).where(eq(sites.id, site.id)).run()
      return { status: 200, json: { accessToken: 'at-2', refreshToken: 'rt-2' } }
    })
    await expect(refreshSiteToken({ site: deps, send, logger }, site.id)).rejects.toMatchObject({
      statusCode: 409,
      code: 'TOKEN_REFRESH_NOT_SET',
    })
  })

  it('answers a failure without storing anything', async () => {
    const site = createSite(deps, withRefresh)
    const result = await refreshSiteToken(
      { site: deps, send: vi.fn(async () => ({ status: 401, json: null })), logger },
      site.id,
    )
    expect(result).toMatchObject({ ok: false, status: 401 })
    expect(loadSiteWithHeaders(deps, site.id)?.refreshToken).toBe('rt-1')
  })

  it('refuses a site without token refresh, an unknown site, and a site with an active scan', async () => {
    const send = ok({ accessToken: 'at' })
    const plain = createSite(deps, SiteInputSchema.parse({ name: 'p', ...siteBase }))
    await expect(refreshSiteToken({ site: deps, send, logger }, plain.id)).rejects.toMatchObject({
      code: 'TOKEN_REFRESH_NOT_SET',
    })
    await expect(refreshSiteToken({ site: deps, send, logger }, 'nope')).rejects.toMatchObject({
      code: 'SITE_NOT_FOUND',
    })
    const busy = createSite(deps, withRefresh)
    createScan(db, { now: deps.now, id: randomUUID }, busy.id, ['nuclei'])
    await expect(refreshSiteToken({ site: deps, send, logger }, busy.id)).rejects.toMatchObject({
      code: 'SCAN_ACTIVE',
    })
    expect(send).not.toHaveBeenCalled()
  })
})
