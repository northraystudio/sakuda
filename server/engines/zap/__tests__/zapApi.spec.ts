import { randomBytes } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import pino from 'pino'
import YAML from 'yaml'
import { beforeEach, describe, expect, it } from 'vitest'
import { parseEnv, type Env } from '../../../config/env'
import type { SiteWithHeaders } from '../../../services/siteService'
import { rm } from 'node:fs/promises'
import { writeSecretFile } from '../../secretFile'
import { EngineError, type LiveAuth } from '../../types'
import { runZapApi } from '../zapApi'
import { writeFakeZap } from './fakeZap'

const FIXTURE = join(__dirname, 'fixtures', 'zap-report.json')
const key = randomBytes(32).toString('base64')
const logger = pino({ level: 'silent' })

function baseSite(overrides: Partial<SiteWithHeaders> = {}): SiteWithHeaders {
  return {
    id: 'site-1',
    name: 'shop',
    frontBaseUrl: 'http://localhost:3000',
    apiBaseUrl: null,
    nucleiPaths: '',
    openapiUrl: null,
    openapiJson: null,
    zapFeSeedPath: '/',
    discoverySeedPaths: '',
    crawlScopePaths: '',
    excludePaths: '',
    nucleiRateLimit: 50,
    zapApiMaxMinutes: 45,
    zapFeSpiderMaxMinutes: 5,
    nonLocalConfirmed: false,
    allowMutatingRequests: false,
    nucleiEnabledRiskTags: [],
    nucleiTags: [],
    openapiAllowedOrigins: [],
    headerNames: [],
    browserStorageNames: [],
    requestShapes: {},
    secretExpiries: {},
    requiresConfirmation: false,
    nucleiMaxMinutes: null,
    nucleiConcurrency: null,
    authCheckPath: null,
    tokenRefresh: null,
    hasRefreshToken: false,
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
    headers: [],
    browserStorage: [],
    refreshToken: null,
    ...overrides,
  }
}

function makeEnv(overrides: Record<string, string> = {}, fakeBin: string, tmp: string): Env {
  return parseEnv({
    SAKUDA_ENCRYPTION_KEY: key,
    SAKUDA_ZAP_CMD: fakeBin,
    SAKUDA_DATA_DIR: tmp,
    SAKUDA_LOCALHOST_ALIAS: 'host.docker.internal',
    ...overrides,
  })
}

describe('runZapApi', () => {
  let tmp: string

  beforeEach(() => {
    tmp = mkdtempSync(join(tmpdir(), 'sakuda-zapapi-'))
  })

  it('throws EngineError when neither openapiUrl nor openapiJson is set', async () => {
    const fakeBin = writeFakeZap(tmp, FIXTURE)
    const env = makeEnv({}, fakeBin, tmp)
    const workDir = join(tmp, 'work')
    await expect(
      runZapApi({
        scanId: 'scan-1',
        engine: 'zap-api',
        site: baseSite(),
        workDir,
        env,
        logger,
        signal: new AbortController().signal,
      }),
    ).rejects.toThrow(/no OpenAPI source/)
  })

  it('writes openapi.json for pasted JSON and references it via apiFile in the plan', async () => {
    const fakeBin = writeFakeZap(tmp, FIXTURE)
    const env = makeEnv({}, fakeBin, tmp)
    const workDir = join(tmp, 'work')
    const openapiJson = JSON.stringify({ openapi: '3.0.0', info: { title: 't' }, paths: {} })
    const site = baseSite({ openapiJson })

    const out = await runZapApi({
      scanId: 'scan-2',
      engine: 'zap-api',
      site,
      workDir,
      env,
      logger,
      signal: new AbortController().signal,
    })

    expect(readFileSync(join(workDir, 'openapi.json'), 'utf8')).toBe(openapiJson)
    const plan: unknown = YAML.parse(readFileSync(join(workDir, 'plan.yaml'), 'utf8'))
    // as: plan is Record<string, unknown> at runtime; narrow just enough to assert the openapi job
    const jobs = (plan as { jobs: Array<{ type: string; parameters: Record<string, unknown> }> })
      .jobs
    const openapiJob = jobs.find((j) => j.type === 'openapi')
    expect(openapiJob?.parameters.apiFile).toBe(join(workDir, 'openapi.json'))
    expect(out.meta.openapiSource).toBe('pasted')
    // the budget the runner enforced is recorded for the page (#84)
    expect(out.meta.timeBudget).toMatchObject({ totalMinutes: expect.any(Number) })
    expect(out.meta.targetUrl).toBe('http://localhost:3000')
  })

  it('fetches the openapiUrl itself and hands ZAP the document as an apiFile (#57)', async () => {
    const fakeBin = writeFakeZap(tmp, FIXTURE)
    // sakuda's own fetch reaches the test server directly; ZAP still gets the alias.
    const env = makeEnv(
      { SAKUDA_LOCALHOST_ALIAS: '', SAKUDA_ZAP_LOCALHOST_ALIAS: 'host.docker.internal' },
      fakeBin,
      tmp,
    )
    const workDir = join(tmp, 'work')
    const seen: Array<{ url: string | undefined; auth: string | undefined }> = []
    const server = createServer((req, res) => {
      seen.push({ url: req.url, auth: req.headers.authorization })
      res.setHeader('content-type', 'application/json')
      res.end('{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{}}')
    })
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r))
    // as: listen() on a TCP port always yields an AddressInfo
    const { port } = server.address() as AddressInfo
    const site = baseSite({
      openapiUrl: `http://127.0.0.1:${port}/openapi.json`,
      headers: [{ name: 'Authorization', value: 'Bearer t' }],
    })

    try {
      const out = await runZapApi({
        scanId: 'scan-3',
        engine: 'zap-api',
        site,
        workDir,
        env,
        logger,
        signal: new AbortController().signal,
      })
      expect(out.meta.openapiSource).toBe('url')
    } finally {
      server.close()
    }

    expect(seen).toEqual([{ url: '/openapi.json', auth: 'Bearer t' }])
    const plan: unknown = YAML.parse(readFileSync(join(workDir, 'plan.yaml'), 'utf8'))
    // as: plan is Record<string, unknown> at runtime; narrow just enough to assert the openapi job
    const jobs = (plan as { jobs: Array<{ type: string; parameters: Record<string, unknown> }> })
      .jobs
    const openapiJob = jobs.find((j) => j.type === 'openapi')
    expect(openapiJob?.parameters.apiFile).toBe(join(workDir, 'openapi-url.json'))
    expect(openapiJob?.parameters).not.toHaveProperty('apiUrl')
    // The fetched document is a secret file: removed once ZAP is done.
    expect(existsSync(join(workDir, 'openapi-url.json'))).toBe(false)
    // No browser is launched for an API scan, so no Firefox pref (-config) is passed.
    const argv = JSON.parse(readFileSync(join(workDir, 'argv.json'), 'utf8')) as string[]
    expect(argv).not.toContain('-config')
  })

  const loginShapeSite = (overrides = {}) =>
    baseSite({
      allowMutatingRequests: true,
      nucleiPaths: 'POST /rest/user/login',
      requestShapes: {
        'POST|front|/rest/user/login': {
          contentType: 'application/json',
          bodyShape: {
            kind: 'json',
            root: { type: 'object', fields: { email: { type: 'string' } } },
          },
        },
      },
      ...overrides,
    })

  it('runs with a generated doc (no user OpenAPI) when active checks and shapes are present', async () => {
    const fakeBin = writeFakeZap(tmp, FIXTURE)
    const env = makeEnv({}, fakeBin, tmp)
    const workDir = join(tmp, 'work')

    const out = await runZapApi({
      scanId: 'scan-gen',
      engine: 'zap-api',
      site: loginShapeSite(),
      workDir,
      env,
      logger,
      signal: new AbortController().signal,
    })

    const plan: unknown = YAML.parse(readFileSync(join(workDir, 'plan.yaml'), 'utf8'))
    const jobs = (plan as { jobs: Array<{ type: string; parameters: Record<string, unknown> }> })
      .jobs
    const openapiJobs = jobs.filter((j) => j.type === 'openapi')
    expect(openapiJobs).toHaveLength(1)
    expect(String(openapiJobs[0]?.parameters.apiFile)).toBe(
      join(workDir, 'generated-openapi-0.json'),
    )
    expect(out.meta.openapiSource).toBe('generated')
    expect(out.meta.generatedDocCount).toBe(1)
  })

  it('runs both the user doc and the generated doc as separate openapi jobs', async () => {
    const fakeBin = writeFakeZap(tmp, FIXTURE)
    const env = makeEnv({}, fakeBin, tmp)
    const workDir = join(tmp, 'work')
    const openapiJson = JSON.stringify({ openapi: '3.0.0', info: { title: 't' }, paths: {} })

    const out = await runZapApi({
      scanId: 'scan-both',
      engine: 'zap-api',
      site: loginShapeSite({ openapiJson }),
      workDir,
      env,
      logger,
      signal: new AbortController().signal,
    })

    const plan: unknown = YAML.parse(readFileSync(join(workDir, 'plan.yaml'), 'utf8'))
    const jobs = (plan as { jobs: Array<{ type: string; parameters: Record<string, unknown> }> })
      .jobs
    const apiFiles = jobs
      .filter((j) => j.type === 'openapi')
      .map((j) => String(j.parameters.apiFile))
    expect(apiFiles).toEqual([
      join(workDir, 'openapi.json'),
      join(workDir, 'generated-openapi-0.json'),
    ])
    expect(out.meta.openapiSource).toBe('pasted+generated')
    expect(out.meta.generatedDocCount).toBe(1)
  })

  it('does not build a generated doc when active checks are off', async () => {
    const fakeBin = writeFakeZap(tmp, FIXTURE)
    const env = makeEnv({}, fakeBin, tmp)
    const workDir = join(tmp, 'work')
    const openapiJson = JSON.stringify({ openapi: '3.0.0', info: { title: 't' }, paths: {} })

    const out = await runZapApi({
      scanId: 'scan-off',
      engine: 'zap-api',
      site: loginShapeSite({ openapiJson, allowMutatingRequests: false }),
      workDir,
      env,
      logger,
      signal: new AbortController().signal,
    })
    expect(out.meta.generatedDocCount).toBe(0)
    expect(out.meta.openapiSource).toBe('pasted')
  })

  it('throws EngineError when zap.sh produces no report', async () => {
    const fakeBin = writeFakeZap(tmp, FIXTURE)
    const env = makeEnv({}, fakeBin, tmp)
    const workDir = join(tmp, 'work')
    const site = baseSite({ openapiJson: '{"openapi":"3.0.0","paths":{}}' })
    process.env.FAKE_ZAP_NO_REPORT = '1'
    try {
      await expect(
        runZapApi({
          scanId: 'scan-4',
          engine: 'zap-api',
          site,
          workDir,
          env,
          logger,
          signal: new AbortController().signal,
        }),
      ).rejects.toThrow(EngineError)
    } finally {
      delete process.env.FAKE_ZAP_NO_REPORT
    }
  })
})

describe('runZapApi with a live auth header (token refresh)', () => {
  it('lets an httpsender script set the refreshed header instead of the replacer, and removes the file after', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'sakuda-zapapi-live-'))
    const fakeBin = writeFakeZap(tmp, FIXTURE)
    const env = makeEnv({}, fakeBin, tmp)
    const workDir = join(tmp, 'work')
    let released = false
    const liveAuth: LiveAuth = {
      headerName: 'Authorization',
      headers: () => [],
      refresh: async () => true,
      async liveHeaderFile(path) {
        await writeSecretFile(path, JSON.stringify({ name: 'Authorization', value: 'Bearer live' }))
        return async () => {
          released = true
          await rm(path, { force: true })
        }
      },
    }

    await runZapApi({
      scanId: 'scan-live',
      engine: 'zap-api',
      site: baseSite({
        openapiJson: JSON.stringify({ openapi: '3.0.0', info: { title: 't' }, paths: {} }),
        headers: [
          { name: 'authorization', value: 'Bearer stale' },
          { name: 'Cookie', value: 'sid=1' },
        ],
      }),
      workDir,
      env,
      logger,
      signal: new AbortController().signal,
      liveAuth,
    })

    const replacer = readFileSync(join(workDir, 'replacer-seen.conf'), 'utf8')
    expect(replacer).toContain('matchstr=Cookie')
    expect(replacer).not.toContain('stale')
    expect(JSON.parse(readFileSync(join(workDir, 'live-auth-seen.json'), 'utf8'))).toEqual({
      name: 'Authorization',
      value: 'Bearer live',
    })
    expect(released).toBe(true)
    expect(existsSync(join(workDir, 'live-auth.json'))).toBe(false)

    const script = readFileSync(join(workDir, 'live-auth.js'), 'utf8')
    expect(script).toContain(JSON.stringify(join(workDir, 'live-auth.json')))
    expect(script).not.toContain('Bearer')
    // as: the plan is YAML of a Record; narrow just enough to read the jobs
    const jobs = (
      YAML.parse(readFileSync(join(workDir, 'plan.yaml'), 'utf8')) as {
        jobs: Array<{ type: string; parameters: Record<string, unknown> }>
      }
    ).jobs
    const firstRequestJob = jobs.findIndex((j) => j.type === 'openapi')
    const add = jobs.findIndex(
      (j) => j.parameters.type === 'httpsender' && j.parameters.action === 'add',
    )
    const enable = jobs.findIndex(
      (j) => j.parameters.type === 'httpsender' && j.parameters.action === 'enable',
    )
    expect(add).toBeGreaterThan(-1)
    expect(add).toBeLessThan(enable)
    expect(enable).toBeLessThan(firstRequestJob)
    expect(jobs[add]?.parameters).toMatchObject({
      name: 'sakuda-live-auth',
      engine: 'ECMAScript : Graal.js',
      file: join(workDir, 'live-auth.js'),
    })
  })

  it('removes the live header file even when ZAP fails', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'sakuda-zapapi-live-fail-'))
    const fakeBin = writeFakeZap(tmp, FIXTURE)
    const env = makeEnv({}, fakeBin, tmp)
    const workDir = join(tmp, 'work')
    let released = false
    const liveAuth: LiveAuth = {
      headerName: 'Authorization',
      headers: () => [],
      refresh: async () => true,
      liveHeaderFile: async () => async () => {
        released = true
      },
    }
    process.env.FAKE_ZAP_NO_REPORT = '1'
    try {
      await expect(
        runZapApi({
          scanId: 'scan-live-fail',
          engine: 'zap-api',
          site: baseSite({ openapiJson: '{"openapi":"3.0.0","paths":{}}' }),
          workDir,
          env,
          logger,
          signal: new AbortController().signal,
          liveAuth,
        }),
      ).rejects.toThrow(EngineError)
    } finally {
      delete process.env.FAKE_ZAP_NO_REPORT
    }
    expect(released).toBe(true)
  })
})
