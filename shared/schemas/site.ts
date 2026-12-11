import { z } from 'zod'
import { NUCLEI_TAG_CHOICES, RISK_TAGS } from '../types/api'
import { BrowserStoragePatchesSchema, BrowserStorageSchema } from './browserStorage'
import { HeaderPatchesSchema, HeadersSchema } from './headers'
import { RefreshTokenSchema, SitePathSchema, TokenRefreshConfigSchema } from './tokenRefresh'
import { siteRequiresConfirmation } from '../utils/localHost'
import { parseNucleiPathLines } from '../utils/nucleiPaths'
import { parseCrawlScopeLines } from '../utils/crawlScope'
import { parseSeedPathLines } from '../utils/seedPaths'

/** Upper bound of the saved target list; `addSiteTargets` enforces the same
 * limit so a discovery save can never leave the site un-editable through
 * the form (which validates against this schema). */
export const NUCLEI_PATHS_MAX_CHARS = 20_000

const emptyToNull = (v: unknown) => (typeof v === 'string' && v.trim() === '' ? null : v)
const HttpUrl = z
  .url({ protocol: /^https?$/, error: 'must be an http(s) URL' })
  .transform((u) => u.replace(/\/+$/, ''))
const OptionalHttpUrl = z.preprocess(emptyToNull, HttpUrl.nullable()).default(null)

/** Upper bound of `openapiAllowedOrigins`. */
export const OPENAPI_ALLOWED_ORIGINS_MAX = 20

/** A bare http(s) origin: scheme, host and optional port — no path, query,
 * fragment or credentials, so the entry means exactly one origin. */
const HttpOrigin = z
  .url({ protocol: /^https?$/, error: 'must be an http(s) URL' })
  .transform((u, ctx) => {
    const url = new URL(u)
    if (url.pathname !== '/' || url.search || url.hash || url.username || url.password) {
      ctx.addIssue({
        code: 'custom',
        message:
          'must be an origin only (scheme://host[:port]), without path, query or credentials',
      })
      return z.NEVER
    }
    return url.origin // normalized: lower-case host, default port dropped
  })

/** `/path` on the front base URL or `api:/path` on the API base URL —
 * never a full URL, so the login check stays on the site's own origins. */
const AuthCheckPath = SitePathSchema

const SiteFieldsSchema = z.object({
  name: z.string().trim().min(1).max(100),
  frontBaseUrl: HttpUrl,
  apiBaseUrl: OptionalHttpUrl,
  nucleiPaths: z.string().max(NUCLEI_PATHS_MAX_CHARS).default(''),
  openapiUrl: OptionalHttpUrl,
  openapiJson: z.preprocess(emptyToNull, z.string().max(5_000_000).nullable()).default(null),
  zapFeSeedPath: z
    .string()
    .regex(/^\/\S*$/, 'must start with "/"')
    .default('/'),
  /** Discovery crawl seeds, one path per line; empty → `zapFeSeedPath`. */
  discoverySeedPaths: z.string().max(5_000).default(''),
  /** Path prefixes the crawls (discovery, zap-fe) may follow, one per line;
   * empty → the whole origin. Seeds are start points, this is the range —
   * see `server/domain/crawlScope`. */
  crawlScopePaths: z.string().max(5_000).default(''),
  excludePaths: z.string().max(5_000).default(''),
  nucleiRateLimit: z.number().int().min(1).max(1000).default(50),
  /** Per-site overrides of SAKUDA_NUCLEI_MAX_MINUTES / SAKUDA_NUCLEI_CONCURRENCY;
   * null → the env value (see server/domain/nucleiLimits). */
  nucleiMaxMinutes: z.number().int().min(1).max(600).nullable().default(null),
  nucleiConcurrency: z.number().int().min(1).max(100).nullable().default(null),
  zapApiMaxMinutes: z.number().int().min(1).max(600).default(45),
  zapFeSpiderMaxMinutes: z.number().int().min(1).max(120).default(5),
  nonLocalConfirmed: z.boolean().default(false),
  /** Site-level opt-in for active injection checks (nuclei DAST). Off by
   * default: a scan then sends passive + signature requests only. See
   * `server/domain/activeScan.ts` for the effective decision. */
  allowMutatingRequests: z.boolean().default(false),
  /** nuclei risk-template groups to un-exclude, effective only under
   * allowMutatingRequests (see server/domain/activeScan). */
  nucleiEnabledRiskTags: z.array(z.enum(RISK_TAGS)).default([]),
  /** Template tags to narrow the nuclei scan to; [] = all (#52). */
  nucleiTags: z
    .array(
      z.enum(NUCLEI_TAG_CHOICES, {
        error: (iss) =>
          `unknown nuclei tag ${JSON.stringify(iss.input)} (allowed: ${NUCLEI_TAG_CHOICES.join(', ')})`,
      }),
    )
    .max(NUCLEI_TAG_CHOICES.length)
    .default([]),
  /** Extra origins an MCP `set_openapi` may use for a non-local openapiUrl,
   * besides the front/API origins (#27). UI-only: MCP writes cannot set it. */
  openapiAllowedOrigins: z
    .array(HttpOrigin)
    .max(OPENAPI_ALLOWED_ORIGINS_MAX)
    .default([])
    .transform((origins) => [...new Set(origins)]),
  /** `[api:]/path` sakuda GETs with the site's headers during a scan to
   * notice a lost login (#74); empty → no check. Always on the site's own
   * front/API origin — a full URL is rejected. */
  authCheckPath: z.preprocess(emptyToNull, AuthCheckPath.nullable()).default(null),
  headers: HeadersSchema.optional(),
  /** Injected into ZAP's browser before the Ajax spider runs (SPA login state). */
  browserStorage: BrowserStorageSchema.optional(),
  /** How a scan refreshes the access token (JSON → JSON); null → never. */
  tokenRefresh: TokenRefreshConfigSchema.nullable().default(null),
  /** Write-only: a new refresh token. Omitted → keep the stored one. */
  refreshToken: RefreshTokenSchema.optional(),
})

type SiteFields = z.infer<typeof SiteFieldsSchema>

/** Cross-field rules shared by create and update — they read neither header
 * nor browser-storage values, so the create/patch shapes can share them
 * verbatim (both secret fields are omitted from the input type). */
function refineSiteFields(
  v: Omit<SiteFields, 'headers' | 'browserStorage' | 'refreshToken'>,
  ctx: z.RefinementCtx,
) {
  const parsed = parseNucleiPathLines(v.nucleiPaths)
  for (const e of parsed.errors) ctx.addIssue({ code: 'custom', path: ['nucleiPaths'], message: e })
  for (const e of parseSeedPathLines(v.discoverySeedPaths).errors)
    ctx.addIssue({ code: 'custom', path: ['discoverySeedPaths'], message: e })
  for (const e of parseCrawlScopeLines(v.crawlScopePaths).errors)
    ctx.addIssue({ code: 'custom', path: ['crawlScopePaths'], message: e })
  if (!v.apiBaseUrl && parsed.lines.some((l) => l.base === 'api')) {
    ctx.addIssue({
      code: 'custom',
      path: ['apiBaseUrl'],
      message: 'apiBaseUrl is required because nucleiPaths contains "api:" lines',
    })
  }
  if (!v.apiBaseUrl && v.authCheckPath?.startsWith('api:')) {
    ctx.addIssue({
      code: 'custom',
      path: ['apiBaseUrl'],
      message: 'apiBaseUrl is required because authCheckPath starts with "api:"',
    })
  }
  if (!v.apiBaseUrl && v.tokenRefresh?.path.startsWith('api:')) {
    ctx.addIssue({
      code: 'custom',
      path: ['apiBaseUrl'],
      message: 'apiBaseUrl is required because the token refresh path starts with "api:"',
    })
  }
  if (v.openapiUrl && v.openapiJson) {
    ctx.addIssue({
      code: 'custom',
      path: ['openapiJson'],
      message: 'set either openapiUrl or openapiJson, not both',
    })
  }
  if (v.openapiJson) {
    // boundary validation: a parse failure becomes a validation issue, not an exception
    try {
      const j: unknown = JSON.parse(v.openapiJson)
      if (typeof j !== 'object' || j === null) throw new Error('not an object')
    } catch {
      ctx.addIssue({
        code: 'custom',
        path: ['openapiJson'],
        message: 'openapiJson must be a JSON object',
      })
    }
  }
  if (
    siteRequiresConfirmation(v.frontBaseUrl, v.apiBaseUrl, v.openapiUrl) &&
    !v.nonLocalConfirmed
  ) {
    ctx.addIssue({
      code: 'custom',
      path: ['nonLocalConfirmed'],
      message:
        'target host is not local: confirm you are authorized to scan it (nonLocalConfirmed)',
    })
  }
}

/** `POST /api/sites`: every header row carries its value, and a token
 * refresh config comes with its refresh token (nothing is stored yet). */
export const SiteInputSchema = SiteFieldsSchema.superRefine(refineSiteFields).superRefine(
  (v, ctx) => {
    if (v.tokenRefresh && v.refreshToken === undefined)
      ctx.addIssue({
        code: 'custom',
        path: ['refreshToken'],
        message: 'a refresh token is required when token refresh is configured',
      })
  },
)

/** `PUT /api/sites/:id`: a header row may omit `value` to keep the stored
 * one (see `siteService.updateSite`). A `SiteInput` is also a valid update,
 * so clients that always send values keep working. */
export const SiteUpdateSchema = SiteFieldsSchema.extend({
  headers: HeaderPatchesSchema.optional(),
  browserStorage: BrowserStoragePatchesSchema.optional(),
}).superRefine(refineSiteFields)

/** `POST /api/auth-check` and `/api/sites/:id/auth-check` (#74): the form's
 * current values, checked once before saving. Header rows without a value
 * keep the stored one (edit mode), exactly like a site update. */
export const AuthCheckInputSchema = z
  .object({
    frontBaseUrl: HttpUrl,
    apiBaseUrl: OptionalHttpUrl,
    authCheckPath: AuthCheckPath,
    nonLocalConfirmed: z.boolean().default(false),
    headers: HeaderPatchesSchema.default([]),
  })
  .superRefine((v, ctx) => {
    if (!v.apiBaseUrl && v.authCheckPath.startsWith('api:'))
      ctx.addIssue({
        code: 'custom',
        path: ['apiBaseUrl'],
        message: 'apiBaseUrl is required because authCheckPath starts with "api:"',
      })
    if (siteRequiresConfirmation(v.frontBaseUrl, v.apiBaseUrl, null) && !v.nonLocalConfirmed)
      ctx.addIssue({
        code: 'custom',
        path: ['nonLocalConfirmed'],
        message:
          'target host is not local: confirm you are authorized to scan it (nonLocalConfirmed)',
      })
  })

export type AuthCheckInput = z.infer<typeof AuthCheckInputSchema>
export type SiteInput = z.infer<typeof SiteInputSchema>
export type SiteUpdateInput = z.infer<typeof SiteUpdateSchema>
