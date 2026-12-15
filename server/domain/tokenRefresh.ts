import { joinUrl } from './hostAlias'
import { jwtExpiry } from './secretExpiry'
import type { Header } from '#shared/schemas/headers'
import type { TokenRefreshConfig } from '#shared/schemas/tokenRefresh'
import type { SitePublic } from '#shared/types/api'

/**
 * The JSON → JSON token refresh, as pure functions: where the request goes,
 * what it carries, and what is read back. The service (`tokenRefresher`)
 * does the I/O around them.
 */

/** Refresh this long before a known (JWT `exp`) expiry, so the engines never
 * see the token lapse between two refreshes. */
export const REFRESH_AHEAD_MS = 60_000
/** Floor of the proactive timer: a token that expires within the margin is
 * refreshed after this much, never in a tight loop. */
export const REFRESH_MIN_DELAY_MS = 5_000

/**
 * The URL a refresh POSTs to: `/path` on the front base URL, `api:/path` on
 * the API base URL. Like the login check, the path is joined onto the
 * site's own base, so the refresh token is never sent to another origin.
 */
export function resolveSitePathUrl(
  site: Pick<SitePublic, 'frontBaseUrl' | 'apiBaseUrl'>,
  raw: string,
): string | null {
  const onApi = raw.startsWith('api:')
  const base = onApi ? site.apiBaseUrl : site.frontBaseUrl
  if (!base) return null
  return joinUrl(base, onApi ? raw.slice('api:'.length) : raw)
}

/** `{ "a": { "b": token } }` for `requestField` "a.b". */
export function buildRefreshBody(config: TokenRefreshConfig, refreshToken: string): string {
  const keys = config.requestField.split('.')
  let body: unknown = refreshToken
  for (const key of keys.reverse()) body = { [key]: body }
  return JSON.stringify(body)
}

function readPath(json: unknown, path: string): unknown {
  let at: unknown = json
  for (const key of path.split('.')) {
    // Own keys only: "__proto__" or "constructor" must read as absent.
    if (typeof at !== 'object' || at === null || Array.isArray(at) || !Object.hasOwn(at, key))
      return undefined
    at = Reflect.get(at, key)
  }
  return at
}

export type RefreshAnswer =
  { ok: true; accessToken: string; refreshToken: string | null } | { ok: false; error: string }

const TOKEN_CHARS = /^[^\r\n]+$/

/**
 * Reads the new tokens out of the refresh endpoint's JSON answer. The access
 * token is required; a refresh token is optional (an endpoint that does not
 * rotate it answers without one). Errors name the field and what was found
 * there — never a value.
 */
export function parseRefreshAnswer(config: TokenRefreshConfig, json: unknown): RefreshAnswer {
  const access = readPath(json, config.accessTokenField)
  if (typeof access !== 'string' || !TOKEN_CHARS.test(access))
    return {
      ok: false,
      error: `the answer has no string at "${config.accessTokenField}" (found ${describe(access)}) — check the access token field against the endpoint's JSON`,
    }
  if (config.refreshTokenField === null)
    return { ok: true, accessToken: access, refreshToken: null }
  const refresh = readPath(json, config.refreshTokenField)
  if (refresh === undefined || refresh === null)
    return { ok: true, accessToken: access, refreshToken: null }
  if (typeof refresh !== 'string' || !TOKEN_CHARS.test(refresh))
    return {
      ok: false,
      error: `"${config.refreshTokenField}" in the answer is not a usable token (found ${describe(refresh)})`,
    }
  return { ok: true, accessToken: access, refreshToken: refresh }
}

function describe(v: unknown): string {
  if (v === undefined) return 'nothing'
  if (v === null) return 'null'
  if (Array.isArray(v)) return 'an array'
  if (typeof v === 'string') return v === '' ? 'an empty string' : 'a string with a line break'
  return `a ${typeof v}`
}

/** The auth header that carries `accessToken`. */
export function accessTokenHeader(config: TokenRefreshConfig, accessToken: string): Header {
  return { name: config.headerName, value: `${config.headerPrefix}${accessToken}` }
}

/**
 * When to refresh proactively: `REFRESH_AHEAD_MS` before the header's JWT
 * `exp`, at least `REFRESH_MIN_DELAY_MS` from now. null when the token's
 * expiry is unknown (not a JWT) — then only engine starts and a rejected
 * login check trigger a refresh.
 */
export function proactiveRefreshDelayMs(header: Header | undefined, now: Date): number | null {
  const expiry = header ? jwtExpiry(header.value) : null
  if (!expiry) return null
  return Math.max(Date.parse(expiry) - now.getTime() - REFRESH_AHEAD_MS, REFRESH_MIN_DELAY_MS)
}
