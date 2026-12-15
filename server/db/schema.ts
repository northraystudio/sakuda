import { blob, index, integer, primaryKey, sqliteTable, text } from 'drizzle-orm/sqlite-core'
import type { BrowserStorageName } from '#shared/schemas/browserStorage'
import type {
  DiscoveredUrl,
  Engine,
  NucleiTag,
  RequestShape,
  RiskTag,
  SeverityCounts,
  ScanAuthLost,
  ScanBlockedBeforeApp,
  ScanTokenRefresh,
  SiteSnapshot,
  TriageStatus,
} from '#shared/types/api'
import type { TokenRefreshConfig } from '#shared/schemas/tokenRefresh'

export const sites = sqliteTable('sites', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  frontBaseUrl: text('front_base_url').notNull(),
  apiBaseUrl: text('api_base_url'),
  nucleiPaths: text('nuclei_paths').notNull(),
  openapiUrl: text('openapi_url'),
  openapiJson: text('openapi_json'),
  zapFeSeedPath: text('zap_fe_seed_path').notNull(),
  discoverySeedPaths: text('discovery_seed_paths').notNull().default(''),
  crawlScopePaths: text('crawl_scope_paths').notNull().default(''),
  excludePaths: text('exclude_paths').notNull(),
  nucleiRateLimit: integer('nuclei_rate_limit').notNull(),
  nucleiMaxMinutes: integer('nuclei_max_minutes'),
  nucleiConcurrency: integer('nuclei_concurrency'),
  zapApiMaxMinutes: integer('zap_api_max_minutes').notNull(),
  zapFeSpiderMaxMinutes: integer('zap_fe_spider_max_minutes').notNull(),
  nonLocalConfirmed: integer('non_local_confirmed', { mode: 'boolean' }).notNull(),
  allowMutatingRequests: integer('allow_mutating_requests', { mode: 'boolean' })
    .notNull()
    .default(false),
  nucleiEnabledRiskTags: text('nuclei_enabled_risk_tags', { mode: 'json' })
    .$type<RiskTag[]>()
    .notNull()
    .default([]),
  nucleiTags: text('nuclei_tags', { mode: 'json' }).$type<NucleiTag[]>().notNull().default([]),
  openapiAllowedOrigins: text('openapi_allowed_origins', { mode: 'json' })
    .$type<string[]>()
    .notNull()
    .default([]),
  /** `[api:]/path` sakuda polls during a scan to notice a lost login (#74);
   * null → no check. */
  authCheckPath: text('auth_check_path'),
  /** How a scan refreshes the access token; null → never. Not secret. */
  tokenRefresh: text('token_refresh', { mode: 'json' }).$type<TokenRefreshConfig>(),
  /** The refresh token, sealed like the headers; null → none stored. */
  refreshTokenEnc: blob('refresh_token_enc', { mode: 'buffer' }),
  headersEnc: blob('headers_enc', { mode: 'buffer' }),
  headerNames: text('header_names', { mode: 'json' }).$type<string[]>().notNull(),
  browserStorageEnc: blob('browser_storage_enc', { mode: 'buffer' }),
  browserStorageNames: text('browser_storage_names', { mode: 'json' })
    .$type<BrowserStorageName[]>()
    .notNull()
    .default([]),
  requestShapes: text('request_shapes', { mode: 'json' })
    .$type<Record<string, RequestShape>>()
    .notNull()
    .default({}),
  /** Plaintext expiry (ISO) of header / storage secrets, keyed by
   * `secretKey` (see server/domain/secretExpiry, #17). Not secret. */
  secretExpiries: text('secret_expiries', { mode: 'json' })
    .$type<Record<string, string>>()
    .notNull()
    .default({}),
  createdAt: text('created_at').notNull(),
  updatedAt: text('updated_at').notNull(),
})
export const scans = sqliteTable(
  'scans',
  {
    id: text('id').primaryKey(),
    siteId: text('site_id')
      .notNull()
      .references(() => sites.id, { onDelete: 'cascade' }),
    status: text('status', { enum: ['queued', 'running', 'done', 'failed'] }).notNull(),
    engines: text('engines', { mode: 'json' }).$type<Engine[]>().notNull(),
    siteSnapshot: text('site_snapshot', { mode: 'json' }).$type<SiteSnapshot>().notNull(),
    error: text('error'),
    /** First time the auth check saw the login rejected (#74); null → never. */
    authLost: text('auth_lost', { mode: 'json' }).$type<ScanAuthLost>(),
    /** Entries that answered a block page at scan start (#82); null → none seen. */
    blockedBeforeApp: text('blocked_before_app', { mode: 'json' }).$type<ScanBlockedBeforeApp>(),
    /** Token refreshes made during the scan; null → the site has none configured. */
    tokenRefresh: text('token_refresh', { mode: 'json' }).$type<ScanTokenRefresh>(),
    createdAt: text('created_at').notNull(),
    startedAt: text('started_at'),
    finishedAt: text('finished_at'),
  },
  (t) => [
    index('scans_site_created_idx').on(t.siteId, t.createdAt),
    index('scans_status_idx').on(t.status),
  ],
)
export const engineRuns = sqliteTable(
  'engine_runs',
  {
    id: text('id').primaryKey(),
    scanId: text('scan_id')
      .notNull()
      .references(() => scans.id, { onDelete: 'cascade' }),
    engine: text('engine', {
      enum: ['nuclei', 'zap-api', 'zap-fe', 'dalfox', 'boundary'],
    }).notNull(),
    status: text('status', { enum: ['running', 'done', 'failed', 'skipped'] }).notNull(),
    startedAt: text('started_at').notNull(),
    finishedAt: text('finished_at'),
    exitCode: integer('exit_code'),
    signal: text('signal'),
    counts: text('counts', { mode: 'json' }).$type<SeverityCounts>().notNull(),
    meta: text('meta', { mode: 'json' }).$type<Record<string, unknown>>().notNull(),
    warnings: text('warnings', { mode: 'json' }).$type<string[]>().notNull(),
    error: text('error'),
  },
  (t) => [index('engine_runs_scan_idx').on(t.scanId)],
)
export const findings = sqliteTable(
  'findings',
  {
    id: text('id').primaryKey(),
    scanId: text('scan_id')
      .notNull()
      .references(() => scans.id, { onDelete: 'cascade' }),
    engineRunId: text('engine_run_id')
      .notNull()
      .references(() => engineRuns.id, { onDelete: 'cascade' }),
    engine: text('engine', {
      enum: ['nuclei', 'zap-api', 'zap-fe', 'dalfox', 'boundary'],
    }).notNull(),
    ruleId: text('rule_id').notNull(),
    name: text('name').notNull(),
    severity: text('severity', { enum: ['critical', 'high', 'medium'] }).notNull(),
    url: text('url').notNull(),
    method: text('method'),
    param: text('param'),
    evidence: text('evidence'),
    description: text('description'),
    solution: text('solution'),
    reference: text('reference'),
    fingerprint: text('fingerprint').notNull(),
    raw: text('raw', { mode: 'json' }).$type<Record<string, unknown>>().notNull(),
  },
  (t) => [
    index('findings_scan_idx').on(t.scanId),
    index('findings_scan_fp_idx').on(t.scanId, t.fingerprint),
  ],
)
/** A crawl-only job: finds URLs for the user to approve as saved targets.
 * Deliberately separate from `scans` — it produces no findings, has no
 * diff/history semantics, and must never show up in the scan list. */
export const discoveries = sqliteTable(
  'discoveries',
  {
    id: text('id').primaryKey(),
    siteId: text('site_id')
      .notNull()
      .references(() => sites.id, { onDelete: 'cascade' }),
    status: text('status', { enum: ['queued', 'running', 'done', 'failed'] }).notNull(),
    urls: text('urls', { mode: 'json' }).$type<DiscoveredUrl[]>().notNull(),
    meta: text('meta', { mode: 'json' }).$type<Record<string, unknown>>().notNull(),
    warnings: text('warnings', { mode: 'json' }).$type<string[]>().notNull(),
    error: text('error'),
    createdAt: text('created_at').notNull(),
    startedAt: text('started_at'),
    finishedAt: text('finished_at'),
  },
  (t) => [
    index('discoveries_site_created_idx').on(t.siteId, t.createdAt),
    index('discoveries_status_idx').on(t.status),
  ],
)
/** MCP API keys (#20). Only the sha256 of each key is stored — the
 * plaintext is shown once at issue time and cannot be recovered. */
export const mcpApiKeys = sqliteTable('mcp_api_keys', {
  id: text('id').primaryKey(),
  label: text('label').notNull(),
  keyHash: text('key_hash').notNull().unique(),
  createdAt: text('created_at').notNull(),
})
/** An agent's verdict on a finding (#18), keyed by site and the same
 * fingerprint the scan diff uses — so it carries over to every later scan of
 * the site that reports the same finding. One row per pair: re-sending a
 * verdict overwrites it. */
export const findingTriage = sqliteTable(
  'finding_triage',
  {
    siteId: text('site_id')
      .notNull()
      .references(() => sites.id, { onDelete: 'cascade' }),
    fingerprint: text('fingerprint').notNull(),
    status: text('status', { enum: ['confirmed', 'false-positive', 'accepted'] })
      .$type<TriageStatus>()
      .notNull(),
    reason: text('reason').notNull(),
    updatedAt: text('updated_at').notNull(),
  },
  (t) => [primaryKey({ columns: [t.siteId, t.fingerprint] })],
)
export type SiteRow = typeof sites.$inferSelect
export type DiscoveryRow = typeof discoveries.$inferSelect
export type ScanRow = typeof scans.$inferSelect
export type EngineRunRow = typeof engineRuns.$inferSelect
export type FindingRow = typeof findings.$inferSelect
export type McpApiKeyRow = typeof mcpApiKeys.$inferSelect
export type FindingTriageRow = typeof findingTriage.$inferSelect
