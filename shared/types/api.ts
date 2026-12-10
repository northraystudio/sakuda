import type { BrowserStorageItem, BrowserStorageName } from '../schemas/browserStorage'
import type { Header } from '../schemas/headers'
import type { TokenRefreshConfig } from '../schemas/tokenRefresh'
import type { TargetMethod } from '../utils/nucleiPaths'

export type Engine = 'nuclei' | 'zap-api' | 'zap-fe' | 'dalfox' | 'boundary'
export const RISK_TAGS = ['dos', 'fuzz', 'intrusive'] as const
export type RiskTag = (typeof RISK_TAGS)[number]
/** nuclei template tags a site may narrow its scan to (#52). Every value
 * yields findings under the fixed `-severity critical,high,medium`: tags whose
 * templates are almost all `info` (`tech`, `panel`) are left out on purpose. */
export const NUCLEI_TAG_CHOICES = [
  'xss',
  'injection',
  'sqli',
  'ssrf',
  'lfi',
  'exposure',
  'config',
  'misconfig',
  'auth-bypass',
  'cve',
] as const
export type NucleiTag = (typeof NUCLEI_TAG_CHOICES)[number]
export type Severity = 'critical' | 'high' | 'medium'
export type SeverityLevel = Severity | 'low' | 'info'
export interface SeverityCounts {
  critical: number
  high: number
  medium: number
  low: number
  info: number
}
/** An agent's verdict on a finding (#18). `false-positive` and `accepted`
 * stop the finding from counting as new in later scans; `confirmed` keeps it
 * counting (and is how a verdict is taken back). */
export const TRIAGE_STATUSES = ['confirmed', 'false-positive', 'accepted'] as const
export type TriageStatus = (typeof TRIAGE_STATUSES)[number]
export interface FindingTriageView {
  status: TriageStatus
  reason: string
  updatedAt: string
}
export type ScanStatus = 'queued' | 'running' | 'done' | 'failed'
export type EngineRunStatus = 'running' | 'done' | 'failed' | 'skipped'
export interface SitePublic {
  id: string
  name: string
  frontBaseUrl: string
  apiBaseUrl: string | null
  nucleiPaths: string
  openapiUrl: string | null
  openapiJson: string | null
  zapFeSeedPath: string
  discoverySeedPaths: string
  /** Crawl range as path prefixes (one per line); '' = whole origin. */
  crawlScopePaths: string
  excludePaths: string
  nucleiRateLimit: number
  /** null → SAKUDA_NUCLEI_MAX_MINUTES (see server/domain/nucleiLimits). */
  nucleiMaxMinutes: number | null
  /** null → SAKUDA_NUCLEI_CONCURRENCY (see server/domain/nucleiLimits). */
  nucleiConcurrency: number | null
  zapApiMaxMinutes: number
  zapFeSpiderMaxMinutes: number
  nonLocalConfirmed: boolean
  /** Opt-in for active injection checks; effective only with ownership established. */
  allowMutatingRequests: boolean
  /** nuclei risk-template groups the user opted this site into; effective only
   * with active checks on (see server/domain/activeScan). */
  nucleiEnabledRiskTags: RiskTag[]
  /** Template tags the nuclei scan is narrowed to; [] = all (the built-in
   * tag list, see server/engines/nuclei/args `nucleiTagsFor`). */
  nucleiTags: NucleiTag[]
  /** Extra origins (besides front/API) an MCP `set_openapi` may point a
   * non-local openapiUrl at. Set in the UI only (#27). */
  openapiAllowedOrigins: string[]
  /** `[api:]/path` polled during a scan to notice a lost login (#74); null → off. */
  authCheckPath: string | null
  /** How a scan refreshes the access token; null → never. Not secret. */
  tokenRefresh: TokenRefreshConfig | null
  /** Whether a refresh token is stored — the value itself is write-only. */
  hasRefreshToken: boolean
  headerNames: string[]
  /** kind + name of each injected browser-storage item; values are write-only. */
  browserStorageNames: BrowserStorageName[]
  /** Value-free request-body shapes of approved non-GET targets, keyed by
   * `targetLineKey` (see #72). Consumed by the generated OpenAPI (#73). */
  requestShapes: Record<string, RequestShape>
  /** Known expiry (ISO) of each auth secret, keyed `header:<name>` or
   * `<kind>:<name>` — values stay write-only, expiry times are not secret. */
  secretExpiries: Record<string, string>
  requiresConfirmation: boolean
  createdAt: string
  updatedAt: string
}
/** One approved non-GET target's saved request shape: the observed media type
 * (media type only, not a secret) plus the value-free body shape. */
/** Decrypted header / browser-storage values of one site, returned only by
 * the loopback-guarded `GET /api/sites/:id/secrets` (#17 — the edit form's
 * show/hide toggle). */
export interface SiteSecrets {
  headers: Header[]
  browserStorage: BrowserStorageItem[]
}
/** Auth capture (#17): the login tab opened in the host Chrome. */
export interface CaptureStart {
  targetId: string
}
/** One captured value, proposed as an edit-form row; `expiresAt` is a
 * cookie's `expires` (or the earliest one, for the combined Cookie header). */
export interface CapturedHeader extends Header {
  expiresAt?: string
}
export interface CapturedStorageItem extends BrowserStorageItem {
  expiresAt?: string
}
/** Rows proposed by a capture. Nothing is saved until the form is. */
export interface CaptureResult {
  headers: CapturedHeader[]
  browserStorage: CapturedStorageItem[]
  /** Values that could not become a row (invalid for the schema, over the limit). */
  skipped: { item: string; reason: string }[]
}
export interface RequestShape {
  contentType: string | null
  bodyShape: BodyShape
}
export type SiteSnapshot = Omit<SitePublic, 'openapiJson' | 'createdAt' | 'updatedAt'> & {
  hasOpenapiJson: boolean
}
export interface ScanSummary {
  id: string
  siteId: string
  status: ScanStatus
  engines: Engine[]
  createdAt: string
  startedAt: string | null
  finishedAt: string | null
  error: string | null
  /** Set once the auth check saw the login rejected mid-scan (#74). */
  authLost: ScanAuthLost | null
  /** Set when an entry answered a known block page at scan start (#82). */
  blockedBeforeApp: ScanBlockedBeforeApp | null
  /** Token refreshes this scan made; null → the site has no token refresh. */
  tokenRefresh: ScanTokenRefresh | null
  counts: SeverityCounts
}
/** Verdict of a one-off login check (#74): `ok` 2xx, `rejected` 401/403,
 * `redirect` 3xx, `unexpected` any other status, `no-answer` timeout or
 * connection error. */
export type AuthCheckOutcome = 'ok' | 'rejected' | 'redirect' | 'unexpected' | 'no-answer'
/** Extra reading of a 401/403 (#79): `blocked-before-app` when the body is a
 * known block page of something in front of the target (e.g. Vite's
 * `allowedHosts` check), so the rejection likely says nothing about the login. */
export type AuthCheckHint = 'blocked-before-app'
export interface AuthCheckResult {
  outcome: AuthCheckOutcome
  /** null when there was no answer. */
  status: number | null
  path: string
  /** null when the answer gave no reason to doubt the verdict. */
  hint: AuthCheckHint | null
}
/** What the scan's auth check saw when the login stopped working: when, at
 * which `[api:]/path`, and the status it got. No header or cookie values. */
export interface ScanAuthLost {
  detectedAt: string
  path: string
  status: number
  /** Absent on scans recorded before #79 and when nothing looked off. */
  hint?: AuthCheckHint
}
/** Why a scan refreshed the access token. */
export type TokenRefreshReason =
  'scan-start' | 'engine-start' | 'phase-start' | 'expiring' | 'login-rejected'
/** Tally of a scan's token refreshes — what was tried, what failed and why
 * the last failure happened. Never holds a token. */
export interface ScanTokenRefresh {
  succeeded: number
  failed: number
  lastAt: string | null
  lastReason: TokenRefreshReason | null
  /** Runbook-style message of the latest failure; null once a later refresh succeeds. */
  lastError: string | null
}
/** Answer of `POST /api/sites/:id/token-refresh` (the form's Refresh now). */
export interface TokenRefreshResult {
  ok: boolean
  /** HTTP status of the refresh endpoint; null when it gave no answer. */
  status: number | null
  message: string
  /** Expiry of the new access token when it is a JWT. */
  accessTokenExpiresAt: string | null
  /** Whether the endpoint returned a new refresh token (it was stored). */
  refreshTokenRotated: boolean
}
/** Which base URL of the site the entry check (#82) sent to. */
export type ScanEntry = 'front' | 'api'
/** An entry that answered a known block page of something in front of the
 * target (#82, same rule as the auth check's `blocked-before-app` hint). */
export interface ScanBlockedEntry {
  entry: ScanEntry
  status: number
}
/** What the scan-start entry check saw: when, and which entries were
 * blocked. No header values, URLs beyond the entry name, or body text. */
export interface ScanBlockedBeforeApp {
  detectedAt: string
  entries: ScanBlockedEntry[]
}
/** `POST /api/sites/:id/scans` answer: the queued scan plus non-blocking
 * warnings (expired / soon-expiring auth secrets, #17). */
export interface CreatedScan extends ScanSummary {
  warnings: string[]
}
export interface SiteListItem extends SitePublic {
  lastScan: ScanSummary | null
}
/** One component of an engine's wall-clock budget, in minutes. */
export interface EngineTimeBudgetPart {
  label: string
  minutes: number
}
/** The wall-clock budget an engine run is given: the parts it is made of
 * and their sum, which is the hard timeout the run is killed at. Computed
 * in one place (server/domain/engineTimeBudget) and recorded by the engine
 * into `meta.timeBudget` at run time. */
export interface EngineTimeBudget {
  parts: EngineTimeBudgetPart[]
  totalMinutes: number
}
/** The budget as the API reports it: `estimated` is false when the engine
 * recorded it at run time, true when it was reconstructed from the site
 * snapshot and the *current* env for a run older than that recording. */
export interface EngineRunLimits extends EngineTimeBudget {
  estimated: boolean
}
export interface EngineRunView {
  id: string
  engine: Engine
  status: EngineRunStatus
  startedAt: string
  finishedAt: string | null
  exitCode: number | null
  signal: string | null
  counts: SeverityCounts
  meta: Record<string, unknown>
  warnings: string[]
  error: string | null
  limits: EngineRunLimits
}
export interface FindingView {
  id: string
  engine: Engine
  ruleId: string
  name: string
  severity: Severity
  url: string
  method: string | null
  param: string | null
  evidence: string | null
  description: string | null
  solution: string | null
  reference: string | null
  fingerprint: string
  /** Not in the previous finished scan, and not triaged as false-positive /
   * accepted. */
  isNew: boolean
  triage: FindingTriageView | null
}
export interface ScanDiff {
  /** The latest finished scan before this one. */
  previousScanId: string
  /** Per engine, the scan its findings are compared against: the latest
   * earlier scan in which that engine finished (#90). It differs from
   * `previousScanId` when the previous scan did not run the engine; an engine
   * that never finished before has no entry, so its findings are all new. */
  baselineScanIds: Partial<Record<Engine, string>>
  newCount: number
  persistingCount: number
  /** Not in the previous scan, but left out of `newCount` because they are
   * triaged as false-positive / accepted. */
  suppressedCount: number
  /** In the previous scan, not in this one, and this scan did look: the
   * finding's engine finished, and (zap-fe) its URL was requested again. */
  resolved: FindingView[]
  /** In the previous scan, not in this one, but this scan did not look —
   * so it says nothing about whether the finding is fixed (#89). */
  unverified: UnverifiedFindingView[]
}
/** Why a previous finding that is absent now could not be checked:
 * `engine-not-run` — its engine did not finish in this scan (not selected,
 * failed or skipped); `url-not-reached` — the engine ran but did not request
 * the finding's URL; `reach-unknown` — the engine ran but left no usable
 * record of the URLs it requested. */
export type UnverifiedReason = 'engine-not-run' | 'url-not-reached' | 'reach-unknown'
export interface UnverifiedFindingView extends FindingView {
  unverifiedReason: UnverifiedReason
}
export interface ScanDetail extends ScanSummary {
  siteName: string
  siteSnapshot: SiteSnapshot
  engineRuns: EngineRunView[]
  findings: FindingView[]
  diff: ScanDiff | null
  /** Server clock at response time; the client derives elapsed time from
   * this rather than its own clock, so a skewed browser clock cannot show a
   * negative or inflated duration. */
  now: string
}
/** What the running engine has reported about itself so far, parsed from its
 * own progress output. Only numbers and allowlisted stage names — never a raw
 * log line, which can carry target URLs or injected header values. */
export interface EngineProgressView {
  engine: Engine
  /** Percent (0–100) of the current phase's planned work; null when the
   * engine does not report one. */
  percent: number | null
  /** Matches reported so far in the current phase; null when unknown. */
  matched: number | null
  /** The current phase / job (e.g. `signature`, `activeScan`); null when unknown. */
  stage: string | null
}
export interface ScanProgressView {
  scanId: string
  status: ScanStatus
  /** null while no engine is running (queued, between engines, finished). */
  progress: EngineProgressView | null
}
export interface HistoryPoint {
  scanId: string
  createdAt: string
  finishedAt: string | null
  status: ScanStatus
  counts: SeverityCounts
  engines: Partial<Record<Engine, SeverityCounts>>
  diff: {
    new: number
    persisting: number
    resolved: number
    /** Gone from the previous scan but not checked by this one (#89). */
    unverified: number
    suppressed: number
  } | null
}
/** The value-free shape of one JSON node: its type, plus (for containers)
 * child field names / element shapes. Never a captured value — only names and
 * type labels. A container nested past the depth cap keeps `truncated: true`
 * and drops its children. */
export interface JsonFieldShape {
  type: 'string' | 'number' | 'boolean' | 'null' | 'object' | 'array'
  /** object: field name → shape (absent when `truncated`). */
  fields?: Record<string, JsonFieldShape>
  /** array: the distinct element shapes (absent when `truncated`). */
  items?: JsonFieldShape[]
  /** A container deeper than the shape's depth cap: only its type is kept. */
  truncated?: true
}
/** The value-free shape of a captured request body (see `bodyShape.ts`).
 * `json` keeps key names + JSON types; `form` keeps field names; everything
 * else (multipart, text, malformed) is `other`. No captured value is ever
 * carried — field names are API contract, values are not stored. */
export type BodyShape =
  { kind: 'json'; root: JsonFieldShape } | { kind: 'form'; fields: string[] } | { kind: 'other' }
/** One URL found by a discovery crawl, after normalization (same origin,
 * fragment stripped, assets/noise/excluded paths removed). */
export interface DiscoveredUrl {
  url: string
  method: string
  statusCode: number
  /** Which crawler first reached it: ZAP's traditional spider, ZAP's Ajax
   * spider, ZAP's Client Spider (browser-driven form submission, active checks
   * only), katana's static JS-bundle crawl, or another ZAP history type. */
  source: 'spider' | 'ajax' | 'client' | 'katana' | 'other'
  /** Request Content-Type observed for a non-GET body, if any. */
  contentType?: string
  /** Value-free shape of the request body, if the crawl captured one. */
  bodyShape?: BodyShape
}
export type DiscoveryStatus = ScanStatus
export interface DiscoverySummary {
  id: string
  siteId: string
  status: DiscoveryStatus
  createdAt: string
  startedAt: string | null
  finishedAt: string | null
  error: string | null
  urlCount: number
}
export interface DiscoveryDetail extends DiscoverySummary {
  urls: DiscoveredUrl[]
  meta: Record<string, unknown>
  warnings: string[]
}
export interface AddTargetsResult {
  site: SitePublic
  added: string[]
  skipped: string[]
}
/** Result of `DELETE /api/sites/:id/targets`: the site after the removal and
 * whether a saved line actually matched (false = idempotent no-op). */
export interface RemoveTargetResult {
  site: SitePublic
  removed: boolean
}

/** One saved target line as the engines see it: method, base and the
 * relative path (query included, host never) — the same identity as
 * `targetLineKey`. Never carries a body shape or a header. */
export interface TargetRef {
  method: TargetMethod
  base: 'front' | 'api'
  path: string
}
/** What one engine does with the saved list on the next scan. */
export interface EngineTargets {
  /** False when the engine cannot run with the site as configured (dalfox
   * without active checks, ZAP API without any OpenAPI source). */
  available: boolean
  /** Saved lines the engine will request. */
  targets: TargetRef[]
  /** Saved lines the engine leaves alone: wrong base, a hash route it cannot
   * reach, or a mutating method on a passive run. */
  skipped: TargetRef[]
}
/** `GET /api/sites/:id/targets`: the saved list every engine shares, and the
 * per-engine view of it — computed by `summarizeTargets`, never edited here. */
export interface TargetSummary {
  /** False when no line is saved (nuclei then scans the base URL roots). */
  configured: boolean
  /** The value of `isActiveScanEnabled` the engines will read. */
  activeChecks: boolean
  /** Saved lines after Exclude paths, in saved order. */
  common: TargetRef[]
  /** GET lines dropped by Exclude paths (count only). */
  excludedCount: number
  engines: Record<Engine, EngineTargets>
  /** Where ZAP API's operations come from on the next scan. */
  zapApiSource: 'openapi' | 'generated' | 'openapi+generated' | 'none'
}
/** One running or queued job, across all sites. Returned by `GET /api/jobs`
 * in the job loop's claim order (running first, then queued scans oldest-first,
 * then queued discoveries oldest-first) — display order = execution order. */
export interface JobView {
  kind: 'scan' | 'discovery'
  status: 'running' | 'queued'
  id: string
  siteId: string
  siteName: string
  createdAt: string
  startedAt: string | null
  /** Only for scans. */
  engines?: Engine[]
}
export interface ApiErrorData {
  code?: string
  issues?: string[]
}
/** An MCP API key as listed (#20) — never the key itself. */
export interface McpKeyView {
  id: string
  label: string
  createdAt: string
}
/** Response of issuing / reissuing a key: the only time `secret` is sent. */
export interface IssuedMcpKey {
  key: McpKeyView
  secret: string
}
