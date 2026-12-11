import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fileURLToPath } from 'node:url'
import { randomBytes } from 'node:crypto'
import { eq } from 'drizzle-orm'
import { Client, InMemoryTransport } from '@modelcontextprotocol/client'
import { openDatabase } from '../../db/client'
import { engineRuns, findings, scans, sites } from '../../db/schema'
import { createSiteCipher } from '../../domain/headerCipher'
import { createScan } from '../../services/scanService'
import { createSite, loadSiteWithHeaders, type SiteServiceDeps } from '../../services/siteService'
import type { AuthCheckSend } from '../../services/authWatch'
import { AGENT_SITE_FIELDS, createSakudaMcpServer, type McpRequestContext } from '../tools'
import { SiteInputSchema, SiteUpdateSchema } from '#shared/schemas/site'

const migrationsFolder = fileURLToPath(new URL('../../db/migrations', import.meta.url))
const TOKEN = 'tok-0123456789'
const STORAGE = 'stored-secret-value'
const timeBudgetEnv = {
  nucleiMaxMinutes: 60,
  httpxMaxMinutes: 5,
  dalfoxMaxMinutes: 10,
  boundaryMaxMinutes: 5,
  engineGraceMinutes: 10,
}

let deps: SiteServiceDeps
let n = 0
/** What `check_auth` sends through; a test sets the status it answers. */
let authCheckSend: ReturnType<typeof vi.fn<AuthCheckSend>>
/** The job loop `cancel_scan` reaches; null = job runner off. */
let jobLoop: { cancelScan: ReturnType<typeof vi.fn<(scanId: string) => boolean>> } | null
let client: Client | undefined

beforeEach(() => {
  n = 0
  deps = {
    db: openDatabase({ file: ':memory:', migrationsFolder }),
    cipher: createSiteCipher(randomBytes(32).toString('base64')),
    now: () => new Date('2026-01-01T00:00:00Z'),
    id: () => `id-${++n}`,
  }
  authCheckSend = vi.fn<AuthCheckSend>(async () => ({ status: 200, bodyHead: null }))
  jobLoop = { cancelScan: vi.fn(() => true) }
})

afterEach(async () => {
  await client?.close()
  client = undefined
})

async function connect(ctx: McpRequestContext = { authenticated: false }): Promise<Client> {
  const server = createSakudaMcpServer(
    { site: deps, timeBudgetEnv, authCheckSend, jobLoop: () => jobLoop },
    ctx,
  )
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair()
  await server.connect(serverTransport)
  client = new Client({ name: 'test', version: '1.0.0' })
  await client.connect(clientTransport)
  return client
}

async function call(c: Client, name: string, args: Record<string, unknown> = {}) {
  const res = await c.callTool({ name, arguments: args })
  const text = (res.content as { type: string; text: string }[])[0]?.text ?? ''
  return { isError: res.isError === true, text, json: res.isError ? null : JSON.parse(text) }
}

/** A site with an Authorization header and a localStorage token, and one
 * finished scan whose single finding reflects both secrets. */
function seed() {
  const site = createSite(deps, {
    ...SiteInputSchema.parse({ name: 'shop', frontBaseUrl: 'http://localhost:3001/' }),
    headers: [{ name: 'Authorization', value: `Bearer ${TOKEN}` }],
    browserStorage: [{ kind: 'localStorage', name: 'token', value: STORAGE }],
  })
  const scan = createScan(deps.db, deps, site.id, ['nuclei'])
  deps.db
    .update(scans)
    .set({ status: 'done', startedAt: scan.createdAt, finishedAt: scan.createdAt })
    .where(eq(scans.id, scan.id))
    .run()
  deps.db
    .insert(engineRuns)
    .values({
      id: 'run-1',
      scanId: scan.id,
      engine: 'nuclei',
      status: 'done',
      startedAt: scan.createdAt,
      finishedAt: scan.createdAt,
      exitCode: 0,
      signal: null,
      counts: { critical: 0, high: 1, medium: 1, low: 0, info: 0 },
      meta: {},
      warnings: [],
      error: null,
    })
    .run()
  const finding = (id: string, severity: 'high' | 'medium', evidence: string) => ({
    id,
    scanId: scan.id,
    engineRunId: 'run-1',
    engine: 'nuclei' as const,
    ruleId: `rule-${id}`,
    name: `finding ${id}`,
    severity,
    url: `http://localhost:3001/api?t=${TOKEN}`,
    method: 'GET',
    param: null,
    evidence,
    description: null,
    solution: null,
    reference: null,
    fingerprint: `fp-${id}`,
    raw: { token: TOKEN },
  })
  deps.db
    .insert(findings)
    .values([
      finding('f1', 'high', `echo Authorization: Bearer ${TOKEN} and ${STORAGE}`),
      finding('f2', 'medium', 'x'.repeat(3000)),
    ])
    .run()
  return { site, scan }
}

describe('sakuda MCP tools', () => {
  it('lists the six read-only tools and the seven write tools', async () => {
    const c = await connect()
    const { tools } = await c.listTools()
    const readOnly = tools.filter((t) => t.annotations?.readOnlyHint === true).map((t) => t.name)
    const writes = tools.filter((t) => t.annotations?.readOnlyHint === false).map((t) => t.name)
    expect(readOnly.sort()).toEqual([
      'check_auth',
      'get_scan',
      'get_site',
      'list_findings',
      'list_scans',
      'list_sites',
    ])
    expect(writes.sort()).toEqual([
      'add_targets',
      'cancel_scan',
      'create_site',
      'set_finding_triage',
      'set_openapi',
      'start_scan',
      'update_site',
    ])
  })

  it('returns sites and scans without any secret value', async () => {
    const { site, scan } = seed()
    const c = await connect()

    const sites = await call(c, 'list_sites')
    expect(sites.json).toEqual([expect.objectContaining({ id: site.id, name: 'shop' })])

    const detail = await call(c, 'get_site', { siteId: site.id })
    expect(detail.json.headerNames).toEqual(['Authorization'])
    expect(detail.json).not.toHaveProperty('openapiJson')

    const scansList = await call(c, 'list_scans', { siteId: site.id })
    expect(scansList.json.map((s: { id: string }) => s.id)).toEqual([scan.id])

    const scanDetail = await call(c, 'get_scan', { scanId: scan.id })
    expect(scanDetail.json).toMatchObject({
      id: scan.id,
      status: 'done',
      findingCount: 2,
      blockedBeforeApp: null, // #82: set only when the scan-start entry check saw a block page
    })
    expect(scanDetail.json).not.toHaveProperty('findings')

    for (const r of [sites, detail, scansList, scanDetail]) {
      expect(r.text).not.toContain(TOKEN)
      expect(r.text).not.toContain(STORAGE)
    }
  })

  it('get_scan marks findings gone since the previous scan as resolved or unverified (#89)', async () => {
    const { scan } = seed()
    // A later scan of the same site that ran one engine and found nothing.
    const later = (id: string, engine: 'nuclei' | 'zap-fe', meta: Record<string, unknown>) => {
      const row = deps.db.select().from(scans).where(eq(scans.id, scan.id)).get()!
      const at = new Date(Date.parse(row.createdAt) + (id === 'scan-b' ? 1000 : 2000)).toISOString()
      deps.db
        .insert(scans)
        .values({ ...row, id, engines: [engine], createdAt: at, startedAt: at, finishedAt: at })
        .run()
      deps.db
        .insert(engineRuns)
        .values({
          id: `run-${id}`,
          scanId: id,
          engine,
          status: 'done',
          startedAt: at,
          finishedAt: at,
          exitCode: 0,
          signal: null,
          counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
          meta,
          warnings: [],
          error: null,
        })
        .run()
    }
    const c = await connect()

    // zap-fe only: the nuclei findings were not looked at.
    later('scan-b', 'zap-fe', { crawledUrls: ['http://localhost:3001/'], crawledUrlCount: 1 })
    const partial = await call(c, 'get_scan', { scanId: 'scan-b' })
    expect(partial.json.diff.resolved).toEqual([])
    // Each engine's comparison scan is named (#90): nuclei last finished in the first scan.
    expect(partial.json.diff.baselineScanIds).toEqual({ nuclei: scan.id })
    expect(
      partial.json.diff.unverified.map((f: Record<string, unknown>) => [
        f.id,
        f.status,
        f.unverifiedReason,
      ]),
    ).toEqual([
      ['f1', 'unverified', 'engine-not-run'],
      ['f2', 'unverified', 'engine-not-run'],
    ])
    expect(partial.json.engineRuns[0].meta).toEqual({ crawledUrlCount: 1 })
    expect(partial.text).not.toContain(TOKEN)

    // Same findings, but the engine that reported them ran again: resolved.
    deps.db.delete(scans).where(eq(scans.id, 'scan-b')).run()
    later('scan-c', 'nuclei', {})
    const full = await call(c, 'get_scan', { scanId: 'scan-c' })
    expect(full.json.diff.unverified).toEqual([])
    expect(full.json.diff.resolved.map((f: Record<string, unknown>) => [f.id, f.status])).toEqual([
      ['f1', 'resolved'],
      ['f2', 'resolved'],
    ])
  })

  it('redacts secrets in findings with labeled placeholders and wraps evidence as untrusted', async () => {
    const { scan } = seed()
    const c = await connect()
    const res = await call(c, 'list_findings', { scanId: scan.id })

    expect(res.text).not.toContain(TOKEN)
    expect(res.text).not.toContain(STORAGE)
    const [high, medium] = res.json.findings
    expect(high.evidence).toEqual({
      untrusted: true,
      source: 'target-response',
      text: 'echo Authorization: [SECRET:header:Authorization] and [SECRET:storage:localStorage:token]',
      truncated: false,
    })
    expect(high.url).toBe('http://localhost:3001/api?t=[SECRET:header:Authorization]')
    expect(high).not.toHaveProperty('raw')
    expect(medium.evidence.truncated).toBe(true)
  })

  it('filters by severity and pages with limit/offset', async () => {
    const { scan } = seed()
    const c = await connect()
    const medium = await call(c, 'list_findings', { scanId: scan.id, severity: 'medium' })
    expect(medium.json.total).toBe(1)
    expect(medium.json.findings[0].id).toBe('f2')

    const page = await call(c, 'list_findings', { scanId: scan.id, limit: 1, offset: 1 })
    expect(page.json).toMatchObject({ total: 2, offset: 1 })
    expect(page.json.findings.map((f: { id: string }) => f.id)).toEqual(['f2'])
  })

  it('reveal without authentication keeps placeholders and says why', async () => {
    const { scan } = seed()
    const c = await connect({ authenticated: false })
    const res = await call(c, 'list_findings', { scanId: scan.id, reveal: true })
    expect(res.text).not.toContain(TOKEN)
    expect(res.json.revealDenied).toMatch(/API key required/)
  })

  it('reveal with authentication returns the real values', async () => {
    const { scan } = seed()
    const c = await connect({ authenticated: true })
    const res = await call(c, 'list_findings', { scanId: scan.id, reveal: true })
    expect(res.text).toContain(TOKEN)
    expect(res.json).not.toHaveProperty('revealDenied')

    const hidden = await call(c, 'list_findings', { scanId: scan.id })
    expect(hidden.text).not.toContain(TOKEN)
  })

  it('reports unknown ids as tool errors', async () => {
    const c = await connect()
    expect(await call(c, 'get_site', { siteId: 'nope' })).toMatchObject({
      isError: true,
      text: 'site nope not found',
    })
    expect(await call(c, 'list_scans', { siteId: 'nope' })).toMatchObject({ isError: true })
    expect(await call(c, 'get_scan', { scanId: 'nope' })).toMatchObject({
      isError: true,
      text: 'scan nope not found',
    })
    expect(await call(c, 'list_findings', { scanId: 'nope' })).toMatchObject({ isError: true })
  })
})

describe('sakuda MCP write tools (#18)', () => {
  function plainSite(input: Record<string, unknown> = {}) {
    return createSite(
      deps,
      SiteInputSchema.parse({ name: 'shop', frontBaseUrl: 'http://localhost:3001/', ...input }),
    )
  }

  describe('add_targets', () => {
    it('appends lines and skips ones already saved, so re-sending is a no-op', async () => {
      const site = plainSite({ nucleiPaths: '/' })
      const c = await connect()
      const first = await call(c, 'add_targets', {
        siteId: site.id,
        lines: ['/api/products', 'POST /api/login'],
      })
      expect(first.json).toMatchObject({ added: ['/api/products', 'POST /api/login'], skipped: [] })
      const again = await call(c, 'add_targets', { siteId: site.id, lines: ['/api/products'] })
      expect(again.json).toMatchObject({ added: [], skipped: ['/api/products'] })
      expect(again.json.nucleiPaths).toBe(first.json.nucleiPaths)
    })

    it('rejects what the UI rejects, writing nothing', async () => {
      const site = plainSite({ nucleiPaths: '/' })
      const c = await connect()
      const bad = await call(c, 'add_targets', { siteId: site.id, lines: ['/ok', 'no-slash'] })
      expect(bad.isError).toBe(true)
      expect(bad.text).toMatch(/^VALIDATION: invalid target line\(s\): no-slash/)
      const apiLine = await call(c, 'add_targets', { siteId: site.id, lines: ['api:/x'] })
      expect(apiLine.text).toBe('VALIDATION: api: lines require apiBaseUrl to be set on the site')
      expect((await call(c, 'get_site', { siteId: site.id })).json.nucleiPaths).toBe('/')
      expect(await call(c, 'add_targets', { siteId: 'nope', lines: ['/x'] })).toMatchObject({
        isError: true,
        text: 'SITE_NOT_FOUND: site nope not found',
      })
    })
  })

  describe('set_openapi', () => {
    it('sets the URL or the JSON (clearing the other) and keeps settings and secrets', async () => {
      const { site } = seed()
      const c = await connect()
      const url = await call(c, 'set_openapi', {
        siteId: site.id,
        openapiUrl: 'http://localhost:3001/openapi.json/',
      })
      expect(url.json).toEqual({
        siteId: site.id,
        openapiUrl: 'http://localhost:3001/openapi.json',
        hasOpenapiJson: false,
      })
      const again = await call(c, 'set_openapi', {
        siteId: site.id,
        openapiUrl: 'http://localhost:3001/openapi.json',
      })
      expect(again.json).toEqual(url.json)

      const json = await call(c, 'set_openapi', { siteId: site.id, openapiJson: '{"openapi":"3"}' })
      expect(json.json).toEqual({ siteId: site.id, openapiUrl: null, hasOpenapiJson: true })

      const stored = loadSiteWithHeaders(deps, site.id)
      expect(stored?.headers).toEqual([{ name: 'Authorization', value: `Bearer ${TOKEN}` }])
      expect(stored?.browserStorage).toEqual([
        { kind: 'localStorage', name: 'token', value: STORAGE },
      ])
      expect(stored?.name).toBe('shop')
    })

    it('runs the same validation as the edit form', async () => {
      const site = plainSite()
      const c = await connect()
      const set = (args: Record<string, unknown>) =>
        call(c, 'set_openapi', { siteId: site.id, ...args })

      expect((await set({})).text).toBe('VALIDATION: pass exactly one of openapiUrl or openapiJson')
      expect((await set({ openapiUrl: 'http://localhost/a', openapiJson: '{}' })).text).toBe(
        'VALIDATION: pass exactly one of openapiUrl or openapiJson',
      )
      expect((await set({ openapiUrl: 'ftp://localhost/a' })).text).toBe(
        'VALIDATION: openapiUrl: must be an http(s) URL',
      )
      expect((await set({ openapiJson: '[1' })).text).toBe(
        'VALIDATION: openapiJson: openapiJson must be a JSON object',
      )
      // An agent cannot confirm a non-local target on the user's behalf.
      const nonLocal = await set({ openapiUrl: 'https://api.example.com/openapi.json' })
      expect(nonLocal.isError).toBe(true)
      expect(nonLocal.text).toContain('nonLocalConfirmed')
      expect((await call(c, 'get_site', { siteId: site.id })).json.openapiUrl).toBeNull()
      expect(
        await call(c, 'set_openapi', { siteId: 'nope', openapiUrl: 'http://localhost/a' }),
      ).toMatchObject({ isError: true, text: 'site nope not found' })
    })

    it('keeps a non-local URL on the origins the user confirmed', async () => {
      const site = plainSite({
        frontBaseUrl: 'https://shop.example.com',
        apiBaseUrl: 'https://api.example.com/v1',
        nonLocalConfirmed: true,
      })
      const c = await connect()
      const set = (openapiUrl: string) => call(c, 'set_openapi', { siteId: site.id, openapiUrl })

      expect((await set('https://api.example.com/openapi.json')).json.openapiUrl).toBe(
        'https://api.example.com/openapi.json',
      )
      expect((await set('https://shop.example.com/spec.json')).isError).toBe(false)
      expect((await set('http://localhost:3001/openapi.json')).isError).toBe(false)
      const elsewhere = await set('https://other.example.net/openapi.json')
      expect(elsewhere.isError).toBe(true)
      expect(elsewhere.text).toMatch(/^OPENAPI_HOST_NOT_CONFIRMED: /)
      expect((await call(c, 'get_site', { siteId: site.id })).json.openapiUrl).toBe(
        'http://localhost:3001/openapi.json',
      )
    })

    it('accepts a non-local URL on an extra origin the user allowed in the UI (#27)', async () => {
      const site = plainSite({
        frontBaseUrl: 'https://shop.example.com',
        nonLocalConfirmed: true,
        openapiAllowedOrigins: ['https://docs.example.com', 'https://cdn.example.org:8443'],
      })
      const c = await connect()
      const set = (openapiUrl: string) => call(c, 'set_openapi', { siteId: site.id, openapiUrl })

      expect((await set('https://docs.example.com/v2/openapi.json')).json.openapiUrl).toBe(
        'https://docs.example.com/v2/openapi.json',
      )
      expect((await set('https://cdn.example.org:8443/spec.json')).isError).toBe(false)
      // Same host, other scheme or port: a different origin, so not allowed.
      for (const url of [
        'http://docs.example.com/openapi.json',
        'https://cdn.example.org/spec.json',
        'https://unlisted.example.net/openapi.json',
      ]) {
        const res = await set(url)
        expect(res.isError).toBe(true)
        expect(res.text).toMatch(/^OPENAPI_HOST_NOT_CONFIRMED: /)
      }
      const got = (await call(c, 'get_site', { siteId: site.id })).json
      expect(got.openapiUrl).toBe('https://cdn.example.org:8443/spec.json')
      expect(got.openapiAllowedOrigins).toEqual([
        'https://docs.example.com',
        'https://cdn.example.org:8443',
      ])
    })
  })

  describe('start_scan', () => {
    it('queues a scan through the same gates as the UI and returns refusals with a reason', async () => {
      const site = plainSite()
      const c = await connect()

      const prereq = await call(c, 'start_scan', { siteId: site.id, engines: ['zap-api'] })
      expect(prereq).toMatchObject({
        isError: true,
        text: 'ENGINE_PREREQ: zap-api requires openapiUrl or openapiJson',
      })

      const started = await call(c, 'start_scan', {
        siteId: site.id,
        engines: ['nuclei', 'nuclei'],
      })
      expect(started.json).toMatchObject({
        siteId: site.id,
        status: 'queued',
        engines: ['nuclei'],
        warnings: [],
      })

      expect(await call(c, 'start_scan', { siteId: site.id, engines: ['nuclei'] })).toMatchObject({
        isError: true,
        text: `SCAN_ACTIVE: site ${site.id} already has an active scan`,
      })
      expect(await call(c, 'start_scan', { siteId: 'nope', engines: ['nuclei'] })).toMatchObject({
        isError: true,
        text: 'SITE_NOT_FOUND: site nope not found',
      })
    })

    it('refuses a non-local site that has not been confirmed', async () => {
      const site = plainSite()
      deps.db
        .update(sites)
        .set({ frontBaseUrl: 'https://shop.example.com' })
        .where(eq(sites.id, site.id))
        .run()
      const c = await connect()
      expect(await call(c, 'start_scan', { siteId: site.id, engines: ['nuclei'] })).toMatchObject({
        isError: true,
        text: 'NON_LOCAL_UNCONFIRMED: site targets a non-local host without confirmation',
      })
    })
  })

  describe('set_finding_triage', () => {
    it('stores the verdict, shows it in reads and drops it from the new findings', async () => {
      const { scan } = seed()
      const c = await connect()
      const set = await call(c, 'set_finding_triage', {
        findingId: 'f1',
        status: 'false-positive',
        reason: 'the header is echoed by our own debug endpoint',
      })
      expect(set.json).toMatchObject({
        fingerprint: 'fp-f1',
        triage: {
          status: 'false-positive',
          reason: 'the header is echoed by our own debug endpoint',
        },
      })
      const again = await call(c, 'set_finding_triage', {
        findingId: 'f1',
        status: 'false-positive',
        reason: 'the header is echoed by our own debug endpoint',
      })
      expect(again.json).toEqual(set.json)

      const onlyNew = await call(c, 'list_findings', { scanId: scan.id, onlyNew: true })
      expect(onlyNew.json.findings.map((f: { id: string }) => f.id)).toEqual(['f2'])
      const all = await call(c, 'list_findings', { scanId: scan.id })
      expect(all.json.findings[0]).toMatchObject({
        id: 'f1',
        isNew: false,
        triage: { status: 'false-positive' },
      })
    })

    it('rejects an unknown finding, an unknown status and an empty reason', async () => {
      seed()
      const c = await connect()
      expect(
        await call(c, 'set_finding_triage', { findingId: 'nope', status: 'accepted', reason: 'r' }),
      ).toMatchObject({ isError: true, text: 'FINDING_NOT_FOUND: finding nope not found' })
      expect(
        (await call(c, 'set_finding_triage', { findingId: 'f1', status: 'wontfix', reason: 'r' }))
          .isError,
      ).toBe(true)
      expect(
        (await call(c, 'set_finding_triage', { findingId: 'f1', status: 'accepted', reason: ' ' }))
          .isError,
      ).toBe(true)
    })
  })
})

describe('sakuda MCP site write tools (#46)', () => {
  const UI_ONLY = [
    'nonLocalConfirmed',
    'allowMutatingRequests',
    'nucleiEnabledRiskTags',
    'openapiAllowedOrigins',
    'tokenRefresh',
    'refreshToken',
  ]

  it('offers every site field except the UI-only ones', () => {
    const formFields = Object.keys(SiteUpdateSchema.shape).filter((k) => !UI_ONLY.includes(k))
    expect(Object.keys(AGENT_SITE_FIELDS).sort()).toEqual(formFields.sort())
  })

  describe('create_site', () => {
    it('creates a site that list_sites and get_site show, with secrets by name only', async () => {
      const c = await connect()
      const created = await call(c, 'create_site', {
        name: 'shop',
        frontBaseUrl: 'http://localhost:3001/',
        nucleiPaths: '/api/products',
        headers: [{ name: 'Authorization', value: `Bearer ${TOKEN}` }],
        browserStorage: [{ kind: 'cookie', name: 'token', value: STORAGE }],
      })
      expect(created.isError).toBe(false)
      expect(created.text).not.toContain(TOKEN)
      expect(created.text).not.toContain(STORAGE)
      expect(created.json).toMatchObject({
        name: 'shop',
        frontBaseUrl: 'http://localhost:3001',
        nucleiPaths: '/api/products',
        headerNames: ['Authorization'],
        nonLocalConfirmed: false,
        allowMutatingRequests: false,
      })

      const got = await call(c, 'get_site', { siteId: created.json.id })
      expect(got.json).toEqual(created.json)
      const listed = await call(c, 'list_sites')
      expect(listed.json.map((s: { id: string }) => s.id)).toEqual([created.json.id])
      expect(loadSiteWithHeaders(deps, created.json.id)?.headers).toEqual([
        { name: 'Authorization', value: `Bearer ${TOKEN}` },
      ])
    })

    it('rejects what POST /api/sites rejects, with the same VALIDATION code', async () => {
      const c = await connect()
      expect(
        (await call(c, 'create_site', { frontBaseUrl: 'http://localhost:3001' })).text,
      ).toMatch(/^VALIDATION: name: /)
      expect(
        (await call(c, 'create_site', { name: 'x', frontBaseUrl: 'ftp://localhost' })).text,
      ).toBe('VALIDATION: frontBaseUrl: must be an http(s) URL')
      const noValue = await call(c, 'create_site', {
        name: 'x',
        frontBaseUrl: 'http://localhost:3001',
        headers: [{ name: 'Authorization' }],
      })
      expect(noValue.text).toMatch(/^VALIDATION: headers\.0\.value: /)
      expect((await call(c, 'list_sites')).json).toEqual([])
    })

    it('refuses a non-local target and the UI-only settings', async () => {
      const c = await connect()
      const nonLocal = await call(c, 'create_site', {
        name: 'x',
        frontBaseUrl: 'https://shop.example.com',
      })
      expect(nonLocal.isError).toBe(true)
      expect(nonLocal.text).toMatch(/^NON_LOCAL_REQUIRES_UI: /)
      for (const [key, value] of [
        ['nonLocalConfirmed', true],
        ['allowMutatingRequests', true],
        ['nucleiEnabledRiskTags', ['dos']],
        ['openapiAllowedOrigins', ['https://docs.example.com']],
      ] as const) {
        const res = await call(c, 'create_site', {
          name: 'x',
          frontBaseUrl: 'https://shop.example.com',
          [key]: value,
        })
        expect(res.isError).toBe(true)
        expect(res.text).toContain(key)
      }
      expect((await call(c, 'list_sites')).json).toEqual([])
    })
  })

  describe('update_site', () => {
    it('changes only the passed fields and keeps secrets unless they are passed', async () => {
      const { site } = seed()
      const c = await connect()
      const before = (await call(c, 'get_site', { siteId: site.id })).json
      const updated = await call(c, 'update_site', {
        siteId: site.id,
        name: 'shop v2',
        nucleiRateLimit: 10,
      })
      expect(updated.json).toEqual({ ...before, name: 'shop v2', nucleiRateLimit: 10 })
      expect(updated.text).not.toContain(TOKEN)
      expect(loadSiteWithHeaders(deps, site.id)?.headers).toEqual([
        { name: 'Authorization', value: `Bearer ${TOKEN}` },
      ])

      // A row without value keeps the stored one; a new value replaces it.
      await call(c, 'update_site', {
        siteId: site.id,
        headers: [{ name: 'Authorization' }, { name: 'X-Api-Key', value: 'k-0123456789' }],
      })
      expect(loadSiteWithHeaders(deps, site.id)?.headers).toEqual([
        { name: 'Authorization', value: `Bearer ${TOKEN}` },
        { name: 'X-Api-Key', value: 'k-0123456789' },
      ])
      const read = await call(c, 'get_site', { siteId: site.id })
      expect(read.text).not.toContain('k-0123456789')
      expect(read.json.headerNames).toEqual(['Authorization', 'X-Api-Key'])
    })

    it('sets the nuclei tag selection, keeps it when omitted, and clears it with [] (#52)', async () => {
      const c = await connect()
      const created = await call(c, 'create_site', {
        name: 'shop',
        frontBaseUrl: 'http://localhost:3001',
        nucleiTags: ['cve', 'xss'],
      })
      expect(created.json.nucleiTags).toEqual(['cve', 'xss'])
      const id = created.json.id
      expect(loadSiteWithHeaders(deps, id)?.nucleiTags).toEqual(['cve', 'xss'])

      await call(c, 'update_site', { siteId: id, name: 'shop v2' })
      expect((await call(c, 'get_site', { siteId: id })).json.nucleiTags).toEqual(['cve', 'xss'])

      const narrowed = await call(c, 'update_site', { siteId: id, nucleiTags: ['exposure'] })
      expect(narrowed.json.nucleiTags).toEqual(['exposure'])
      const cleared = await call(c, 'update_site', { siteId: id, nucleiTags: [] })
      expect(cleared.json.nucleiTags).toEqual([])
    })

    it('rejects an unknown nuclei tag naming the value, writing nothing (#52)', async () => {
      const site = createSite(
        deps,
        SiteInputSchema.parse({ name: 'shop', frontBaseUrl: 'http://localhost:3001' }),
      )
      const c = await connect()
      const res = await call(c, 'update_site', { siteId: site.id, nucleiTags: ['xss', 'tech'] })
      expect(res.isError).toBe(true)
      expect(res.text).toMatch(/^VALIDATION: nucleiTags\.1: unknown nuclei tag "tech"/)
      const created = await call(c, 'create_site', {
        name: 'x',
        frontBaseUrl: 'http://localhost:3001',
        nucleiTags: ['nope'],
      })
      expect(created.text).toMatch(/^VALIDATION: nucleiTags\.0: unknown nuclei tag "nope"/)
      expect((await call(c, 'get_site', { siteId: site.id })).json.nucleiTags).toEqual([])
    })

    it('rejects invalid input and unknown sites, writing nothing', async () => {
      const site = createSite(
        deps,
        SiteInputSchema.parse({ name: 'shop', frontBaseUrl: 'http://localhost:3001' }),
      )
      const c = await connect()
      expect(
        (await call(c, 'update_site', { siteId: site.id, nucleiPaths: 'api:/x' })).text,
      ).toMatch(/^VALIDATION: apiBaseUrl: /)
      expect((await call(c, 'update_site', { siteId: site.id, name: '' })).text).toMatch(
        /^VALIDATION: name: /,
      )
      expect(await call(c, 'update_site', { siteId: 'nope', name: 'x' })).toMatchObject({
        isError: true,
        text: 'SITE_NOT_FOUND: site nope not found',
      })
      const res = await call(c, 'update_site', { siteId: site.id, allowMutatingRequests: true })
      expect(res.isError).toBe(true)
      expect(res.text).toContain('allowMutatingRequests')
      // An agent cannot widen where an OpenAPI URL may live (#27).
      const widen = await call(c, 'update_site', {
        siteId: site.id,
        openapiAllowedOrigins: ['https://docs.example.com'],
      })
      expect(widen.isError).toBe(true)
      expect(widen.text).toContain('openapiAllowedOrigins')
      expect((await call(c, 'get_site', { siteId: site.id })).json.openapiAllowedOrigins).toEqual(
        [],
      )
      expect((await call(c, 'get_site', { siteId: site.id })).json).toMatchObject({
        name: 'shop',
        nucleiPaths: '',
        allowMutatingRequests: false,
      })
    })

    it('keeps non-local URLs on the origins the user confirmed', async () => {
      const local = createSite(
        deps,
        SiteInputSchema.parse({ name: 'local', frontBaseUrl: 'http://localhost:3001' }),
      )
      const remote = createSite(
        deps,
        SiteInputSchema.parse({
          name: 'remote',
          frontBaseUrl: 'https://shop.example.com',
          nonLocalConfirmed: true,
        }),
      )
      const c = await connect()
      const toRemote = await call(c, 'update_site', {
        siteId: local.id,
        frontBaseUrl: 'https://shop.example.com',
      })
      expect(toRemote.text).toMatch(/^NON_LOCAL_REQUIRES_UI: /)

      expect(
        (
          await call(c, 'update_site', {
            siteId: remote.id,
            apiBaseUrl: 'https://shop.example.com/api',
          })
        ).json.apiBaseUrl,
      ).toBe('https://shop.example.com/api')
      const elsewhere = await call(c, 'update_site', {
        siteId: remote.id,
        apiBaseUrl: 'https://api.other.example.net',
      })
      expect(elsewhere.text).toMatch(/^HOST_NOT_CONFIRMED: https:\/\/api\.other\.example\.net /)
      expect((await call(c, 'get_site', { siteId: remote.id })).json.apiBaseUrl).toBe(
        'https://shop.example.com/api',
      )
    })
  })
})

describe('sakuda MCP login check and stop (#74)', () => {
  it('check_auth sends the saved headers to the saved path and reports the verdict', async () => {
    const { site } = seed()
    deps.db.update(sites).set({ authCheckPath: '/me' }).where(eq(sites.id, site.id)).run()
    const c = await connect()

    authCheckSend.mockResolvedValueOnce({ status: 200, bodyHead: null })
    expect((await call(c, 'check_auth', { siteId: site.id })).json).toEqual({
      outcome: 'ok',
      status: 200,
      path: '/me',
      hint: null,
    })
    expect(authCheckSend).toHaveBeenCalledWith(
      'http://localhost:3001/me',
      [{ name: 'Authorization', value: `Bearer ${TOKEN}` }],
      expect.any(AbortSignal),
    )

    // A block page in front of the app keeps the verdict and adds the hint (#79).
    authCheckSend.mockResolvedValueOnce({
      status: 403,
      bodyHead: 'Blocked request. This host ("host.docker.internal") is not allowed.',
    })
    expect((await call(c, 'check_auth', { siteId: site.id })).json).toMatchObject({
      outcome: 'rejected',
      status: 403,
      hint: 'blocked-before-app',
    })

    authCheckSend.mockResolvedValueOnce({ status: 401, bodyHead: null })
    const rejected = await call(c, 'check_auth', { siteId: site.id })
    expect(rejected.json.outcome).toBe('rejected')
    expect(rejected.text).not.toContain(TOKEN)

    authCheckSend.mockResolvedValueOnce({ status: 302, bodyHead: null })
    expect((await call(c, 'check_auth', { siteId: site.id })).json.outcome).toBe('redirect')

    authCheckSend.mockRejectedValueOnce(new Error('ECONNREFUSED'))
    expect((await call(c, 'check_auth', { siteId: site.id })).json).toEqual({
      outcome: 'no-answer',
      status: null,
      path: '/me',
      hint: null,
    })
  })

  it('check_auth refuses a site without a check path, and an unknown site', async () => {
    const { site } = seed()
    const c = await connect()
    const unset = await call(c, 'check_auth', { siteId: site.id })
    expect(unset.isError).toBe(true)
    expect(unset.text).toMatch(/^AUTH_CHECK_NOT_SET:/)
    expect((await call(c, 'check_auth', { siteId: 'nope' })).text).toMatch(/^SITE_NOT_FOUND:/)
    expect(authCheckSend).not.toHaveBeenCalled()
  })

  it('cancel_scan stops a running scan through the job loop', async () => {
    const { site } = seed()
    const scan = createScan(deps.db, deps, site.id, ['nuclei'])
    deps.db.update(scans).set({ status: 'running' }).where(eq(scans.id, scan.id)).run()
    const c = await connect()

    const res = await call(c, 'cancel_scan', { scanId: scan.id })
    expect(res.json).toEqual({ id: scan.id, cancelRequested: true })
    expect(jobLoop?.cancelScan).toHaveBeenCalledWith(scan.id)
  })

  it('cancel_scan refuses a scan that is not running, or when the job runner is off', async () => {
    const { site, scan: done } = seed()
    const c = await connect()
    expect((await call(c, 'cancel_scan', { scanId: done.id })).text).toMatch(/^SCAN_NOT_RUNNING:/)

    const running = createScan(deps.db, deps, site.id, ['nuclei'])
    deps.db.update(scans).set({ status: 'running' }).where(eq(scans.id, running.id)).run()
    jobLoop = null
    expect((await call(c, 'cancel_scan', { scanId: running.id })).text).toMatch(
      /^SCAN_NOT_RUNNING:/,
    )
  })
})
