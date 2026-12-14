import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { fileURLToPath } from 'node:url'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync } from 'node:fs'
import { rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { eq, sql } from 'drizzle-orm'
import { openDatabase, type Db } from '../../db/client'
import { engineRuns, findings, scans, sites } from '../../db/schema'
import { parseEnv, type Env } from '../../config/env'
import { createSiteCipher, DecryptError } from '../../domain/headerCipher'
import { EngineError, type EngineOutput, type EngineRunner } from '../../engines/types'
import { logger } from '../../lib/logger'
import { createSite, loadSiteWithHeaders, type SiteServiceDeps } from '../siteService'
import type { TokenRefreshSend } from '../tokenRefresher'
import type { AuthCheckSend } from '../authWatch'
import { createScan } from '../scanService'
import { runScan, USER_CANCEL_REASON, type ScanRunnerDeps } from '../scanRunner'
import { SiteInputSchema } from '#shared/schemas/site'
import { emptyCounts } from '#shared/utils/severity'
import type { Engine } from '#shared/types/api'

const migrationsFolder = fileURLToPath(new URL('../../db/migrations', import.meta.url))
const base = SiteInputSchema.parse({
  name: 'shop',
  frontBaseUrl: 'http://localhost:3001/',
  nucleiPaths: '/\n/api/products',
  openapiUrl: 'http://localhost:3001/openapi.json',
})

let db: Db
let env: Env
let siteDeps: SiteServiceDeps
let n = 0
const now = () => new Date('2026-02-01T00:00:00.000Z')
const id = () => `id-${++n}`
const tmpDataDirs: string[] = []

afterAll(async () => {
  await Promise.all(tmpDataDirs.map((dir) => rm(dir, { recursive: true, force: true })))
})

function successOutput(overrides: Partial<EngineOutput> = {}): EngineOutput {
  return {
    findings: [],
    counts: emptyCounts(),
    meta: {},
    warnings: [],
    exitCode: 0,
    signal: null,
    ...overrides,
  }
}

function makeDeps(runners: Partial<Record<Engine, EngineRunner>>): ScanRunnerDeps {
  const full: Record<Engine, EngineRunner> = {
    nuclei: vi.fn<EngineRunner>(async () => successOutput()),
    'zap-api': vi.fn<EngineRunner>(async () => successOutput()),
    'zap-fe': vi.fn<EngineRunner>(async () => successOutput()),
    dalfox: vi.fn<EngineRunner>(async () => successOutput()),
    boundary: vi.fn<EngineRunner>(async () => successOutput()),
    ...runners,
  }
  return {
    db,
    env,
    cipher: siteDeps.cipher,
    runners: full,
    logger,
    now,
    id,
    // No real request to the target in tests: every entry answers normally.
    entryCheckSend: vi.fn<AuthCheckSend>(async () => ({ status: 200, bodyHead: null })),
  }
}

beforeEach(() => {
  n = 0
  db = openDatabase({ file: ':memory:', migrationsFolder })
  const dataDir = mkdtempSync(join(tmpdir(), 'sakuda-scanrunner-'))
  tmpDataDirs.push(dataDir)
  env = parseEnv({
    SAKUDA_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    SAKUDA_DATA_DIR: dataDir,
  })
  siteDeps = { db, cipher: createSiteCipher(env.encryptionKey), now, id: randomUUID }
})

describe('runScan', () => {
  it('runs every engine, records counts/meta and findings with fingerprints', async () => {
    const site = createSite(siteDeps, base)
    const scan = createScan(db, { now, id }, site.id, ['nuclei', 'zap-fe'])
    const nucleiOut = successOutput({
      counts: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
      findings: [
        {
          engine: 'nuclei',
          ruleId: 'rule-1',
          name: 'Finding one',
          severity: 'critical',
          url: 'http://localhost:3001/a',
          method: null,
          param: null,
          evidence: null,
          description: null,
          solution: null,
          reference: null,
          raw: {},
        },
      ],
    })
    const deps = makeDeps({ nuclei: vi.fn(async () => nucleiOut) })

    await runScan(deps, scan.id, new AbortController().signal)

    const runs = db.select().from(engineRuns).where(eq(engineRuns.scanId, scan.id)).all()
    expect(runs).toHaveLength(2)
    const nucleiRun = runs.find((r) => r.engine === 'nuclei')
    expect(nucleiRun?.status).toBe('done')
    expect(nucleiRun?.counts).toEqual({ critical: 1, high: 0, medium: 0, low: 0, info: 0 })

    const foundRows = db.select().from(findings).where(eq(findings.scanId, scan.id)).all()
    expect(foundRows).toHaveLength(1)
    expect(foundRows[0]?.fingerprint).toBe('nuclei|rule-1|http://localhost:3001/a|')
    expect(foundRows[0]?.engineRunId).toBe(nucleiRun?.id)

    const scanRow = db.select().from(scans).where(eq(scans.id, scan.id)).get()
    expect(scanRow?.status).toBe('done')
    expect(scanRow?.error).toBeNull()
    expect(scanRow?.finishedAt).not.toBeNull()
  })

  it('records a skipped engine run (not done/failed) and keeps the scan done', async () => {
    const site = createSite(siteDeps, base)
    const scan = createScan(db, { now, id }, site.id, ['dalfox', 'nuclei'])
    const deps = makeDeps({
      dalfox: vi.fn(async () =>
        successOutput({ skipped: true, warnings: ['skipped: active checks off'], exitCode: null }),
      ),
    })

    await runScan(deps, scan.id, new AbortController().signal)

    const runs = db.select().from(engineRuns).where(eq(engineRuns.scanId, scan.id)).all()
    const dalfoxRun = runs.find((r) => r.engine === 'dalfox')
    const nucleiRun = runs.find((r) => r.engine === 'nuclei')
    expect(dalfoxRun?.status).toBe('skipped')
    expect(nucleiRun?.status).toBe('done')

    // A skipped run is neither success nor failure: the scan is done, not failed.
    const scanRow = db.select().from(scans).where(eq(scans.id, scan.id)).get()
    expect(scanRow?.status).toBe('done')
    expect(scanRow?.error).toBeNull()
  })

  it('reports failed + skipped counts when no engine succeeded but some were skipped', async () => {
    const site = createSite(siteDeps, base)
    const scan = createScan(db, { now, id }, site.id, ['nuclei', 'dalfox'])
    const deps = makeDeps({
      nuclei: vi.fn(async () => {
        throw new EngineError('boom')
      }),
      dalfox: vi.fn(async () => successOutput({ skipped: true })),
    })

    await runScan(deps, scan.id, new AbortController().signal)

    const scanRow = db.select().from(scans).where(eq(scans.id, scan.id)).get()
    expect(scanRow?.status).toBe('failed')
    expect(scanRow?.error).toBe('1 engine run(s) failed, 1 skipped')
  })

  it('marks a scan done (not failed) when its only engine run was skipped', async () => {
    const site = createSite(siteDeps, base)
    const scan = createScan(db, { now, id }, site.id, ['dalfox'])
    const deps = makeDeps({
      dalfox: vi.fn(async () => successOutput({ skipped: true })),
    })

    await runScan(deps, scan.id, new AbortController().signal)

    const scanRow = db.select().from(scans).where(eq(scans.id, scan.id)).get()
    expect(scanRow?.status).toBe('done')
    expect(scanRow?.error).toMatch(/skipped/i)
  })

  it('keeps running other engines when one fails, and records the runbook', async () => {
    const site = createSite(siteDeps, base)
    const scan = createScan(db, { now, id }, site.id, ['nuclei', 'zap-fe'])
    const deps = makeDeps({
      nuclei: vi.fn(async () => {
        throw new EngineError('boom', 'check the runbook')
      }),
    })

    await runScan(deps, scan.id, new AbortController().signal)

    const runs = db.select().from(engineRuns).where(eq(engineRuns.scanId, scan.id)).all()
    const nucleiRun = runs.find((r) => r.engine === 'nuclei')
    const feRun = runs.find((r) => r.engine === 'zap-fe')
    expect(nucleiRun?.status).toBe('failed')
    expect(nucleiRun?.error).toBe('boom\nRunbook: check the runbook')
    expect(feRun?.status).toBe('done')

    const scanRow = db.select().from(scans).where(eq(scans.id, scan.id)).get()
    expect(scanRow?.status).toBe('done')
    expect(scanRow?.error).toBe('1 engine run(s) failed')
  })

  it('marks the scan failed when every engine run fails', async () => {
    const site = createSite(siteDeps, base)
    const scan = createScan(db, { now, id }, site.id, ['nuclei', 'zap-fe'])
    const deps = makeDeps({
      nuclei: vi.fn(async () => {
        throw new Error('nuclei down')
      }),
      'zap-fe': vi.fn(async () => {
        throw new Error('zap down')
      }),
    })

    await runScan(deps, scan.id, new AbortController().signal)

    const scanRow = db.select().from(scans).where(eq(scans.id, scan.id)).get()
    expect(scanRow?.status).toBe('failed')
    expect(scanRow?.error).toBe('all 2 engine run(s) failed')
  })

  it('coerces a non-Error rejection to a string', async () => {
    const site = createSite(siteDeps, base)
    const scan = createScan(db, { now, id }, site.id, ['nuclei'])
    const deps = makeDeps({
      nuclei: vi.fn(async () => {
        throw 'raw-string-rejection'
      }),
    })

    await runScan(deps, scan.id, new AbortController().signal)

    const run = db.select().from(engineRuns).where(eq(engineRuns.scanId, scan.id)).get()
    expect(run?.error).toBe('raw-string-rejection')
  })

  it('fails the scan immediately with "aborted" when the signal is already aborted', async () => {
    const site = createSite(siteDeps, base)
    const scan = createScan(db, { now, id }, site.id, ['nuclei'])
    const deps = makeDeps({})
    const ac = new AbortController()
    ac.abort()

    await runScan(deps, scan.id, ac.signal)

    expect(deps.runners.nuclei).not.toHaveBeenCalled()
    const scanRow = db.select().from(scans).where(eq(scans.id, scan.id)).get()
    expect(scanRow?.status).toBe('failed')
    expect(scanRow?.error).toBe('aborted: server shutting down')
    const runs = db.select().from(engineRuns).where(eq(engineRuns.scanId, scan.id)).all()
    expect(runs).toHaveLength(0)
  })

  it('logs and returns without touching the db when the scan row is gone', async () => {
    const deps = makeDeps({})
    await expect(
      runScan(deps, 'missing-scan', new AbortController().signal),
    ).resolves.toBeUndefined()
  })

  it('marks the scan failed (never stuck running) when loading the site throws outside the engine loop', async () => {
    // headersEnc must be non-null so loadSiteWithHeaders actually calls
    // cipher.open (an empty header set short-circuits to `[]`).
    const site = createSite(siteDeps, { ...base, headers: [{ name: 'Cookie', value: 'a=b' }] })
    const scan = createScan(db, { now, id }, site.id, ['nuclei'])
    const deps = makeDeps({})
    // Simulate a rotated/corrupt encryption key: cipher.open throws
    // DecryptError from inside loadSiteWithHeaders, before the per-engine
    // try/catch in runScan is ever reached.
    deps.cipher = {
      ...siteDeps.cipher,
      headers: {
        seal: siteDeps.cipher.headers.seal,
        open: () => {
          throw new DecryptError('decryption failed (key/AAD mismatch or tampering)')
        },
      },
    }

    await runScan(deps, scan.id, new AbortController().signal)

    const scanRow = db.select().from(scans).where(eq(scans.id, scan.id)).get()
    expect(scanRow?.status).toBe('failed')
    expect(scanRow?.finishedAt).not.toBeNull()
    expect(scanRow?.error).toContain('scan runner crashed')
    expect(scanRow?.error).toContain('decryption failed')
    expect(deps.runners.nuclei).not.toHaveBeenCalled()
  })

  it('fails the scan when the site was deleted before the scan started', async () => {
    const site = createSite(siteDeps, base)
    const scan = createScan(db, { now, id }, site.id, ['nuclei'])
    // sites -> scans is ON DELETE CASCADE, so the site is removed with FK
    // enforcement briefly relaxed to leave the (already-created) scan row
    // orphaned, simulating a race between deletion and the job loop.
    db.run(sql`PRAGMA foreign_keys = OFF`)
    db.delete(sites).where(eq(sites.id, site.id)).run()
    db.run(sql`PRAGMA foreign_keys = ON`)
    const deps = makeDeps({})

    await runScan(deps, scan.id, new AbortController().signal)

    const scanRow = db.select().from(scans).where(eq(scans.id, scan.id)).get()
    expect(scanRow?.status).toBe('failed')
    expect(scanRow?.error).toBe('site was deleted before the scan started')
  })

  describe('auth check (#74)', () => {
    const finding = (engine: Engine) => ({
      engine,
      ruleId: 'r',
      name: 'n',
      severity: 'high' as const,
      url: 'http://localhost:3001/a',
      method: null,
      param: null,
      evidence: null,
      description: null,
      solution: null,
      reference: null,
      raw: {},
    })

    it('records an entry that answers a block page at scan start, and still runs every engine (#82)', async () => {
      const site = createSite(siteDeps, base)
      const scan = createScan(db, { now, id }, site.id, ['nuclei', 'zap-fe'])
      const entryCheckSend = vi.fn<AuthCheckSend>(async () => ({
        status: 403,
        bodyHead: 'Blocked request. This host ("host.docker.internal") is not allowed.',
      }))
      const deps = { ...makeDeps({}), entryCheckSend }

      await runScan(deps, scan.id, new AbortController().signal)

      const row = db.select().from(scans).where(eq(scans.id, scan.id)).get()
      expect(row?.blockedBeforeApp).toEqual({
        detectedAt: expect.any(String),
        entries: [{ entry: 'front', status: 403 }],
      })
      expect(row?.status).toBe('done')
      expect(deps.runners.nuclei).toHaveBeenCalledTimes(1)
      expect(deps.runners['zap-fe']).toHaveBeenCalledTimes(1)
      expect(entryCheckSend).toHaveBeenCalledWith(
        `${site.frontBaseUrl}/`,
        [],
        expect.any(AbortSignal),
      )
    })

    it('keeps scanning when the entry check itself throws (#82)', async () => {
      const site = createSite(siteDeps, base)
      const scan = createScan(db, { now, id }, site.id, ['nuclei'])
      const deps = makeDeps({})
      // Fails before any request is sent — outside the per-entry error handling.
      Object.defineProperty(deps, 'entryCheckSend', {
        get() {
          throw new Error('entry check broke')
        },
      })

      await runScan(deps, scan.id, new AbortController().signal)

      const row = db.select().from(scans).where(eq(scans.id, scan.id)).get()
      expect(row?.status).toBe('done')
      expect(row?.blockedBeforeApp).toBeNull()
      expect(deps.runners.nuclei).toHaveBeenCalledTimes(1)
    })

    it('records nothing when the entries answer normally (#82)', async () => {
      const site = createSite(siteDeps, base)
      const scan = createScan(db, { now, id }, site.id, ['nuclei'])
      await runScan(makeDeps({}), scan.id, new AbortController().signal)
      const row = db.select().from(scans).where(eq(scans.id, scan.id)).get()
      expect(row?.blockedBeforeApp).toBeNull()
      expect(row?.status).toBe('done')
    })

    it('records a login lost mid-scan on the scan, keeping the scan running to the end', async () => {
      const site = createSite(siteDeps, { ...base, authCheckPath: '/me' })
      const scan = createScan(db, { now, id }, site.id, ['nuclei', 'zap-fe'])
      let status = 200
      const send = vi.fn(async () => ({ status, bodyHead: null }))
      const deps = {
        ...makeDeps({
          // The login breaks while nuclei runs; wait until the check sees it.
          nuclei: vi.fn(async () => {
            status = 401
            await vi.waitFor(
              () =>
                expect(
                  db.select().from(scans).where(eq(scans.id, scan.id)).get()?.authLost,
                ).not.toBeNull(),
              { timeout: 2000, interval: 5 },
            )
            return successOutput()
          }),
        }),
        authCheck: { send, intervalMs: 5 },
      }

      await runScan(deps, scan.id, new AbortController().signal)

      const row = db.select().from(scans).where(eq(scans.id, scan.id)).get()
      expect(row?.authLost).toEqual({
        detectedAt: '2026-02-01T00:00:00.000Z',
        path: '/me',
        status: 401,
      })
      expect(row?.status).toBe('done')
      expect(send).toHaveBeenCalledWith('http://localhost:3001/me', [], expect.any(AbortSignal))
    })

    it('never checks, and leaves authLost null, when the site has no check path', async () => {
      const site = createSite(siteDeps, base)
      const scan = createScan(db, { now, id }, site.id, ['nuclei'])
      const send = vi.fn(async () => ({ status: 401, bodyHead: null }))

      await runScan(
        { ...makeDeps({}), authCheck: { send, intervalMs: 5 } },
        scan.id,
        new AbortController().signal,
      )

      expect(send).not.toHaveBeenCalled()
      const row = db.select().from(scans).where(eq(scans.id, scan.id)).get()
      expect(row?.authLost).toBeNull()
      expect(row?.status).toBe('done')
    })

    it('ends a user-cancelled scan as failed "cancelled by user" and keeps earlier findings', async () => {
      const site = createSite(siteDeps, base)
      const scan = createScan(db, { now, id }, site.id, ['nuclei', 'zap-fe', 'zap-api'])
      const ac = new AbortController()
      const nuclei = vi.fn(async () => successOutput())
      const deps = makeDeps({
        // Order is zap-api → zap-fe → nuclei (ENGINE_ORDER).
        'zap-api': vi.fn(async () =>
          successOutput({
            findings: [finding('zap-api')],
            counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
          }),
        ),
        // zap-fe is running when the user stops the scan.
        'zap-fe': vi.fn(
          ({ signal }) =>
            new Promise<EngineOutput>((_resolve, reject) => {
              signal.addEventListener('abort', () =>
                reject(new EngineError('aborted: server shutting down')),
              )
              ac.abort(USER_CANCEL_REASON)
            }),
        ),
        nuclei,
      })

      await runScan(deps, scan.id, ac.signal)

      const row = db.select().from(scans).where(eq(scans.id, scan.id)).get()
      expect(row?.status).toBe('failed')
      expect(row?.error).toBe('cancelled by user')
      const runs = db.select().from(engineRuns).where(eq(engineRuns.scanId, scan.id)).all()
      expect(runs.find((r) => r.engine === 'zap-fe')?.error).toBe('cancelled by user')
      expect(runs.find((r) => r.engine === 'zap-api')?.status).toBe('done')
      expect(runs.some((r) => r.engine === 'nuclei')).toBe(false)
      expect(nuclei).not.toHaveBeenCalled()
      expect(db.select().from(findings).where(eq(findings.scanId, scan.id)).all()).toHaveLength(1)
    })
  })
})

describe('runScan with token refresh', () => {
  const withRefresh = SiteInputSchema.parse({
    ...base,
    headers: [
      { name: 'Authorization', value: 'Bearer old' },
      { name: 'Cookie', value: 'sid=1' },
    ],
    tokenRefresh: { path: '/auth/refresh' },
    refreshToken: 'rt-0',
  })

  /** A refresh endpoint that hands out at-1, at-2, … and rotates rt-N. */
  function counting(): TokenRefreshSend {
    let i = 0
    return vi.fn<TokenRefreshSend>(async () => {
      i++
      return { status: 200, json: { accessToken: `at-${i}`, refreshToken: `rt-${i}` } }
    })
  }

  function recordingRunner(seen: { headers: string[]; live: string | undefined }[]): EngineRunner {
    return vi.fn<EngineRunner>(async (input) => {
      seen.push({
        headers: input.site.headers.map((h) => `${h.name}: ${h.value}`),
        live: input.liveAuth?.headerName,
      })
      return successOutput()
    })
  }

  it('refreshes at scan start and before each later engine, and hands engines the fresh header', async () => {
    const site = createSite(siteDeps, withRefresh)
    const scan = createScan(db, { now, id }, site.id, ['nuclei', 'zap-fe'])
    const seen: { headers: string[]; live: string | undefined }[] = []
    const send = counting()
    const deps = {
      ...makeDeps({ nuclei: recordingRunner(seen), 'zap-fe': recordingRunner(seen) }),
      tokenRefreshSend: send,
    }

    await runScan(deps, scan.id, new AbortController().signal)

    expect(send).toHaveBeenCalledTimes(2)
    expect(vi.mocked(send).mock.calls.map((c) => c[1])).toEqual([
      '{"refreshToken":"rt-0"}',
      '{"refreshToken":"rt-1"}',
    ])
    expect(seen.map((s) => s.headers[0])).toEqual([
      'Authorization: Bearer at-1',
      'Authorization: Bearer at-2',
    ])
    expect(seen.every((s) => s.headers[1] === 'Cookie: sid=1')).toBe(true)
    expect(seen.every((s) => s.live === 'Authorization')).toBe(true)

    const row = db.select().from(scans).where(eq(scans.id, scan.id)).get()
    expect(row?.status).toBe('done')
    expect(row?.tokenRefresh).toMatchObject({
      succeeded: 2,
      failed: 0,
      lastReason: 'engine-start',
      lastError: null,
    })
    // The next scan starts from the latest tokens.
    const stored = loadSiteWithHeaders(siteDeps, site.id)
    expect(stored?.headers[0]?.value).toBe('Bearer at-2')
    expect(stored?.refreshToken).toBe('rt-2')
  })

  it('stops waiting on an in-flight refresh as soon as the user cancels the scan', async () => {
    const site = createSite(siteDeps, withRefresh)
    const scan = createScan(db, { now, id }, site.id, ['nuclei'])
    const ac = new AbortController()
    const nuclei = vi.fn(async () => successOutput())
    // An endpoint that never answers: only an abort ends the request.
    const send = vi.fn<TokenRefreshSend>(
      (_url, _body, _headers, signal) =>
        new Promise((_resolve, reject) => {
          signal.addEventListener('abort', () => reject(new Error('aborted')))
          ac.abort(USER_CANCEL_REASON)
        }),
    )
    const deps = { ...makeDeps({ nuclei }), tokenRefreshSend: send }

    const started = Date.now()
    await runScan(deps, scan.id, ac.signal)

    // Well under the 10 s refresh timeout.
    expect(Date.now() - started).toBeLessThan(2_000)
    expect(nuclei).not.toHaveBeenCalled()
    const row = db.select().from(scans).where(eq(scans.id, scan.id)).get()
    expect(row?.status).toBe('failed')
    expect(row?.error).toBe('cancelled by user')
  })

  it('runs on with the old headers when a refresh fails, and records why', async () => {
    const site = createSite(siteDeps, withRefresh)
    const scan = createScan(db, { now, id }, site.id, ['nuclei'])
    const seen: { headers: string[]; live: string | undefined }[] = []
    const deps = {
      ...makeDeps({ nuclei: recordingRunner(seen) }),
      tokenRefreshSend: vi.fn<TokenRefreshSend>(async () => ({ status: 401, json: {} })),
    }

    await runScan(deps, scan.id, new AbortController().signal)

    expect(seen[0]?.headers[0]).toBe('Authorization: Bearer old')
    const row = db.select().from(scans).where(eq(scans.id, scan.id)).get()
    expect(row?.status).toBe('done')
    expect(row?.tokenRefresh?.failed).toBe(1)
    expect(row?.tokenRefresh?.lastError).toContain('answered 401')
    expect(JSON.stringify(row?.tokenRefresh)).not.toContain('rt-0')
  })

  it('wins a rejected login back with a refresh instead of recording it lost', async () => {
    const site = createSite(siteDeps, { ...withRefresh, authCheckPath: '/me' })
    const scan = createScan(db, { now, id }, site.id, ['nuclei'])
    // Only at-2 is accepted: the scan-start refresh's at-1 is rejected.
    const check = vi.fn<AuthCheckSend>(async (_url, headers) => ({
      status: headers.some((h) => h.value === 'Bearer at-2') ? 200 : 401,
      bodyHead: null,
    }))
    const deps: ScanRunnerDeps = {
      ...makeDeps({
        nuclei: vi.fn<EngineRunner>(async () => {
          await vi.waitFor(() => expect(check).toHaveBeenCalledTimes(2), {
            timeout: 2000,
            interval: 5,
          })
          return successOutput()
        }),
      }),
      authCheck: { send: check, intervalMs: 60_000 },
      tokenRefreshSend: counting(),
    }

    await runScan(deps, scan.id, new AbortController().signal)

    const row = db.select().from(scans).where(eq(scans.id, scan.id)).get()
    expect(row?.authLost).toBeNull()
    expect(row?.tokenRefresh).toMatchObject({ succeeded: 2, lastReason: 'login-rejected' })
  })

  it('leaves sites without token refresh as before', async () => {
    const site = createSite(siteDeps, base)
    const scan = createScan(db, { now, id }, site.id, ['nuclei'])
    const seen: { headers: string[]; live: string | undefined }[] = []
    const send = vi.fn<TokenRefreshSend>()
    await runScan(
      { ...makeDeps({ nuclei: recordingRunner(seen) }), tokenRefreshSend: send },
      scan.id,
      new AbortController().signal,
    )
    expect(send).not.toHaveBeenCalled()
    expect(seen[0]?.live).toBeUndefined()
    expect(db.select().from(scans).where(eq(scans.id, scan.id)).get()?.tokenRefresh).toBeNull()
  })
})
