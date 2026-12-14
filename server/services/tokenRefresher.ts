import { rm } from 'node:fs/promises'
import { rewriteLoopbackHost } from '../domain/hostAlias'
import { jwtExpiry } from '../domain/secretExpiry'
import {
  accessTokenHeader,
  buildRefreshBody,
  parseRefreshAnswer,
  proactiveRefreshDelayMs,
  resolveSitePathUrl,
} from '../domain/tokenRefresh'
import { replaceSecretFile } from '../engines/secretFile'
import type { Logger } from '../lib/logger'
import { readBodyHead } from './authWatch'
import { hasActiveScan } from './activeJobs'
import { ServiceError } from './errors'
import {
  loadSiteWithHeaders,
  storeRefreshedTokens,
  upsertHeader,
  type RefreshedTokens,
  type SiteServiceDeps,
  type SiteWithHeaders,
} from './siteService'
import type { Header } from '#shared/schemas/headers'
import { sameHeaderName } from '#shared/utils/headerName'
import type { TokenRefreshConfig } from '#shared/schemas/tokenRefresh'
import type { TokenRefreshReason, TokenRefreshResult } from '#shared/types/api'

/** Per-request timeout of one refresh. */
export const TOKEN_REFRESH_TIMEOUT_MS = 10_000
const MAX_TIMER_MS = 2 ** 31 - 1
/** How much of the refresh answer is read — a token pair is far smaller. */
export const TOKEN_REFRESH_MAX_BODY_BYTES = 256 * 1024

/** What the refresh endpoint answered: its status and, when the body is
 * JSON, the parsed body. */
export interface TokenRefreshAnswer {
  status: number
  json: unknown
}

/** POSTs one refresh request; throws when there is no answer. */
export type TokenRefreshSend = (
  url: string,
  body: string,
  headers: Header[],
  signal: AbortSignal,
) => Promise<TokenRefreshAnswer>

/** The real sender: a JSON POST, redirects not followed (a redirect to a
 * login page is the endpoint's answer, not a page to load). */
export function fetchTokenRefresh(localhostAlias: string | undefined): TokenRefreshSend {
  return async (url, body, headers, signal) => {
    const h = new Headers()
    for (const { name, value } of headers) h.set(name, value)
    h.set('content-type', 'application/json')
    h.set('accept', 'application/json')
    const res = await fetch(rewriteLoopbackHost(url, localhostAlias), {
      method: 'POST',
      headers: h,
      body,
      redirect: 'manual',
      signal,
    })
    const text = await readBodyHead(res, TOKEN_REFRESH_MAX_BODY_BYTES)
    let json: unknown = undefined
    try {
      json = JSON.parse(text)
    } catch {
      // Not JSON: `parseRefreshAnswer` reports the missing field, and the
      // status already says what the endpoint thought of the request.
    }
    return { status: res.status, json }
  }
}

/** One refresh attempt, without side effects: the outcome to store, or a
 * runbook-style error. Never carries a token in `error`. */
export type RefreshOutcome =
  | ({ ok: true; status: number } & RefreshedTokens)
  | { ok: false; status: number | null; error: string }

export interface RefreshRequest {
  site: Pick<SiteWithHeaders, 'frontBaseUrl' | 'apiBaseUrl'>
  config: TokenRefreshConfig
  refreshToken: string
  /** The site's current headers; every one but the refreshed header itself
   * goes along (cookies the endpoint may need — an expired access token is
   * of no use to it). */
  headers: Header[]
  send: TokenRefreshSend
  signal: AbortSignal
}

export async function requestTokenRefresh(r: RefreshRequest): Promise<RefreshOutcome> {
  const { config } = r
  const url = resolveSitePathUrl(r.site, config.path)
  if (!url)
    return {
      ok: false,
      status: null,
      error: `token refresh path "${config.path}" needs an API base URL (it starts with "api:")`,
    }
  let answer: TokenRefreshAnswer
  try {
    answer = await r.send(
      url,
      buildRefreshBody(config, r.refreshToken),
      r.headers.filter((h) => !sameHeaderName(h.name, config.headerName)),
      AbortSignal.any([r.signal, AbortSignal.timeout(TOKEN_REFRESH_TIMEOUT_MS)]),
    )
  } catch (e) {
    return {
      ok: false,
      status: null,
      error: `no answer from the token refresh endpoint ${config.path} (${e instanceof Error ? e.message : String(e)}) — check that the target is up and the path is right`,
    }
  }
  if (answer.status < 200 || answer.status >= 300)
    return {
      ok: false,
      status: answer.status,
      error: `token refresh endpoint ${config.path} answered ${answer.status} — the refresh token may be expired, revoked or already used; paste a fresh one in Edit site → Authentication, and check the request field name ("${config.requestField}")`,
    }
  const parsed = parseRefreshAnswer(config, answer.json)
  if (!parsed.ok)
    return {
      ok: false,
      status: answer.status,
      error: `token refresh endpoint ${config.path} answered ${answer.status}, but ${parsed.error}`,
    }
  return {
    ok: true,
    status: answer.status,
    header: accessTokenHeader(config, parsed.accessToken),
    refreshToken: parsed.refreshToken,
  }
}

export interface TokenRefreshResultEvent {
  reason: TokenRefreshReason
  ok: boolean
  /** Runbook-style message of a failure; never a token. */
  error?: string
}

export interface TokenRefresherOptions {
  site: SiteWithHeaders
  send: TokenRefreshSend
  /** Stores the new tokens for later scans (see `storeRefreshedTokens`). */
  /** Stores the tokens for the next scan; false when the site no longer has
   * token refresh (changed or deleted mid-scan), so nothing was stored. */
  persist: (tokens: RefreshedTokens) => boolean
  logger: Logger
  now: () => Date
  onResult: (event: TokenRefreshResultEvent) => void
}

/** A scan's view of the site's auth headers while tokens are refreshed. */
export interface TokenRefresher {
  /** The headers as of the latest successful refresh. */
  headers(): Header[]
  /** The name of the header a refresh rewrites. */
  readonly headerName: string
  /** Refreshes now — concurrent calls share one request. Resolves false
   * (never throws) when the refresh failed; the old headers stay in use. */
  refresh(reason: TokenRefreshReason): Promise<boolean>
  /**
   * Keeps `path` holding the refreshed header as `{"name","value"}` JSON
   * (0600, replaced atomically on every refresh) until the returned release
   * runs, which removes the file. A long engine run (ZAP) re-reads it so a
   * token refreshed mid-run reaches it.
   */
  liveHeaderFile(path: string): Promise<() => Promise<void>>
  /** Stops the proactive timer and waits for an in-flight refresh. */
  stop(): Promise<void>
}

/**
 * Keeps a scan's access token fresh: on demand (scan start, each engine
 * start, a rejected login check) and proactively shortly before a JWT
 * access token expires. Each success is persisted, so a rotated refresh
 * token is never lost, and pushed to the live header files. Returns null
 * when the site has no token refresh or no stored refresh token.
 */
export function createTokenRefresher(o: TokenRefresherOptions): TokenRefresher | null {
  const config = o.site.tokenRefresh
  if (!config || !o.site.refreshToken) return null
  let headers = o.site.headers
  let refreshToken = o.site.refreshToken
  let inFlight: Promise<boolean> | null = null
  let timer: NodeJS.Timeout | null = null
  let stopped = false
  const ac = new AbortController()
  const liveFiles = new Set<string>()
  const log = o.logger.child({ operation: 'tokenRefresh', path: config.path })

  const current = (): Header | undefined =>
    headers.find((h) => sameHeaderName(h.name, config.headerName))

  const writeLive = async (path: string): Promise<void> => {
    const header = current()
    if (header) await replaceSecretFile(path, JSON.stringify(header))
  }

  const schedule = (): void => {
    if (timer) clearTimeout(timer)
    timer = null
    if (stopped) return
    const delay = proactiveRefreshDelayMs(current(), o.now())
    if (delay === null) return
    // setTimeout overflows past 2^31-1 ms (~24.8 days) and fires at once.
    timer = setTimeout(() => void refresher.refresh('expiring'), Math.min(delay, MAX_TIMER_MS))
  }

  const attempt = async (reason: TokenRefreshReason): Promise<boolean> => {
    const outcome = await requestTokenRefresh({
      site: o.site,
      config,
      refreshToken,
      headers,
      send: o.send,
      signal: ac.signal,
    })
    if (stopped && !outcome.ok) return false
    if (!outcome.ok) {
      log.warn({ reason, status: outcome.status, err: outcome.error }, 'token refresh failed')
      o.onResult({ reason, ok: false, error: outcome.error })
      // No reschedule: a token past its expiry would retry every few seconds.
      // The next engine start or a rejected login check tries again.
      return false
    }
    headers = upsertHeader(headers, outcome.header)
    if (outcome.refreshToken !== null) refreshToken = outcome.refreshToken
    // Persist first: a rotated refresh token that only lived in memory would
    // leave the next scan with a revoked one.
    try {
      if (!o.persist({ header: outcome.header, refreshToken: outcome.refreshToken }))
        log.error(
          { reason, refreshTokenRotated: outcome.refreshToken !== null },
          'refreshed tokens not stored: the site no longer has token refresh; this scan uses them, and if the endpoint rotates refresh tokens, paste a fresh one in Edit site → Authentication',
        )
    } catch (e) {
      log.error(
        { reason, err: e instanceof Error ? e.message : String(e) },
        'could not store the refreshed tokens; this scan uses them, the next one starts from the stored values',
      )
    }
    for (const path of liveFiles) {
      try {
        await writeLive(path)
      } catch (e) {
        log.error(
          { reason, file: path, err: e instanceof Error ? e.message : String(e) },
          'could not update the live header file; ZAP keeps the previous token',
        )
      }
    }
    log.info(
      {
        reason,
        status: outcome.status,
        headerName: outcome.header.name,
        accessTokenExpiresAt: jwtExpiry(outcome.header.value),
        refreshTokenRotated: outcome.refreshToken !== null,
      },
      'token refreshed',
    )
    o.onResult({ reason, ok: true })
    schedule()
    return true
  }

  const refresher: TokenRefresher = {
    headerName: config.headerName,
    headers: () => headers,
    refresh(reason) {
      if (stopped) return Promise.resolve(false)
      inFlight ??= attempt(reason).finally(() => {
        inFlight = null
      })
      return inFlight
    },
    async liveHeaderFile(path) {
      await writeLive(path)
      liveFiles.add(path)
      return async () => {
        liveFiles.delete(path)
        await rm(path, { force: true })
        await rm(`${path}.tmp`, { force: true })
      }
    },
    async stop() {
      stopped = true
      if (timer) clearTimeout(timer)
      ac.abort()
      await inFlight
    },
  }
  schedule()
  return refresher
}

export interface RefreshSiteTokenDeps {
  site: SiteServiceDeps
  send: TokenRefreshSend
  logger: Logger
}

/**
 * The edit form's **Refresh now**: one refresh with the saved settings,
 * stored on success — the way to check a token refresh config before a
 * scan relies on it, and to renew an expired access token by hand. Refused
 * while a scan is queued or running: it holds the refresh token in memory,
 * and rotating it underneath would leave that scan with a used one.
 */
export async function refreshSiteToken(
  deps: RefreshSiteTokenDeps,
  siteId: string,
): Promise<TokenRefreshResult> {
  const site = loadSiteWithHeaders(deps.site, siteId)
  if (!site) throw new ServiceError(404, 'SITE_NOT_FOUND', `site ${siteId} not found`)
  if (!site.tokenRefresh || !site.refreshToken)
    throw new ServiceError(
      409,
      'TOKEN_REFRESH_NOT_SET',
      `site ${siteId} has no token refresh — save a refresh path and refresh token in Edit site → Authentication first`,
    )
  if (site.requiresConfirmation && !site.nonLocalConfirmed)
    throw new ServiceError(
      409,
      'NON_LOCAL_NOT_CONFIRMED',
      `site ${siteId} targets a non-local host the user has not confirmed in the sakuda UI`,
    )
  if (hasActiveScan(deps.site.db, siteId))
    throw new ServiceError(
      409,
      'SCAN_ACTIVE',
      `site ${siteId} has a scan queued or running; it refreshes the token itself — try again once it ends`,
    )
  const outcome = await requestTokenRefresh({
    site,
    config: site.tokenRefresh,
    refreshToken: site.refreshToken,
    headers: site.headers,
    send: deps.send,
    signal: new AbortController().signal,
  })
  const log = deps.logger.child({ operation: 'tokenRefresh', siteId, path: site.tokenRefresh.path })
  if (!outcome.ok) {
    log.warn({ status: outcome.status, err: outcome.error }, 'manual token refresh failed')
    return {
      ok: false,
      status: outcome.status,
      message: outcome.error,
      accessTokenExpiresAt: null,
      refreshTokenRotated: false,
    }
  }
  if (!storeRefreshedTokens(deps.site, siteId, outcome)) {
    // The site lost its token refresh (or was deleted) while the request was
    // out. Saying "refreshed" would hide that a rotated refresh token is gone.
    log.error(
      { status: outcome.status, refreshTokenRotated: outcome.refreshToken !== null },
      'token refreshed but not stored: the site no longer has token refresh',
    )
    throw new ServiceError(
      409,
      'TOKEN_REFRESH_NOT_SET',
      `site ${siteId} lost its token refresh settings while refreshing, so the new tokens were not stored — if the endpoint rotates refresh tokens, paste a fresh one in Edit site → Authentication`,
    )
  }
  const accessTokenExpiresAt = jwtExpiry(outcome.header.value)
  const refreshTokenRotated = outcome.refreshToken !== null
  log.info({ status: outcome.status, accessTokenExpiresAt, refreshTokenRotated }, 'token refreshed')
  return {
    ok: true,
    status: outcome.status,
    message: `refreshed: ${outcome.header.name} now carries a new access token${refreshTokenRotated ? ' and the new refresh token was stored' : ''}`,
    accessTokenExpiresAt,
    refreshTokenRotated,
  }
}
