import { describe, expect, it } from 'vitest'
import {
  accessTokenHeader,
  buildRefreshBody,
  parseRefreshAnswer,
  proactiveRefreshDelayMs,
  REFRESH_AHEAD_MS,
  REFRESH_MIN_DELAY_MS,
  resolveSitePathUrl,
} from '../tokenRefresh'
import { TokenRefreshConfigSchema } from '#shared/schemas/tokenRefresh'

const config = TokenRefreshConfigSchema.parse({ path: 'api:/auth/refresh' })

/** An unsigned JWT whose `exp` is `expSeconds` (only `exp` is ever read). */
function jwt(expSeconds: number): string {
  const part = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url')
  return `${part({ alg: 'none' })}.${part({ exp: expSeconds })}.`
}

describe('TokenRefreshConfigSchema', () => {
  it('fills the common JSON → JSON defaults', () => {
    expect(config).toEqual({
      path: 'api:/auth/refresh',
      requestField: 'refreshToken',
      accessTokenField: 'accessToken',
      refreshTokenField: 'refreshToken',
      headerName: 'Authorization',
      headerPrefix: 'Bearer ',
    })
  })

  it('reads an empty refresh token field as "not rotated"', () => {
    expect(
      TokenRefreshConfigSchema.parse({ path: '/r', refreshTokenField: ' ' }).refreshTokenField,
    ).toBeNull()
  })

  it('rejects a full URL and a field that is not a dot path', () => {
    expect(TokenRefreshConfigSchema.safeParse({ path: 'https://evil.test/r' }).success).toBe(false)
    expect(
      TokenRefreshConfigSchema.safeParse({ path: '/r', accessTokenField: 'a[0]' }).success,
    ).toBe(false)
    expect(
      TokenRefreshConfigSchema.safeParse({ path: '/r', headerPrefix: 'Bearer\n' }).success,
    ).toBe(false)
  })
})

describe('resolveSitePathUrl', () => {
  const site = { frontBaseUrl: 'http://localhost:3000', apiBaseUrl: 'http://localhost:8080' }

  it('joins the path onto the front or (api:) API base', () => {
    expect(resolveSitePathUrl(site, '/auth/refresh')).toBe('http://localhost:3000/auth/refresh')
    expect(resolveSitePathUrl(site, 'api:/auth/refresh')).toBe('http://localhost:8080/auth/refresh')
  })

  it('never leaves the site origin, even for a "//host" path', () => {
    expect(new URL(resolveSitePathUrl(site, '//evil.test/x') ?? '').host).toBe('localhost:3000')
  })

  it('is null for api: without an API base URL', () => {
    expect(resolveSitePathUrl({ ...site, apiBaseUrl: null }, 'api:/r')).toBeNull()
  })
})

describe('buildRefreshBody', () => {
  it('sends the refresh token under the request field', () => {
    expect(JSON.parse(buildRefreshBody(config, 'rt-1'))).toEqual({ refreshToken: 'rt-1' })
  })

  it('nests a dot path', () => {
    const nested = { ...config, requestField: 'auth.refresh_token' }
    expect(JSON.parse(buildRefreshBody(nested, 'rt-1'))).toEqual({
      auth: { refresh_token: 'rt-1' },
    })
  })
})

describe('parseRefreshAnswer', () => {
  it('reads both tokens', () => {
    expect(parseRefreshAnswer(config, { accessToken: 'at', refreshToken: 'rt' })).toEqual({
      ok: true,
      accessToken: 'at',
      refreshToken: 'rt',
    })
  })

  it('reads dot paths', () => {
    const nested = {
      ...config,
      accessTokenField: 'data.tokens.access',
      refreshTokenField: 'data.tokens.refresh',
    }
    expect(
      parseRefreshAnswer(nested, { data: { tokens: { access: 'at', refresh: 'rt' } } }),
    ).toMatchObject({ ok: true, accessToken: 'at', refreshToken: 'rt' })
  })

  it('treats a missing refresh token as "not rotated"', () => {
    expect(parseRefreshAnswer(config, { accessToken: 'at' })).toEqual({
      ok: true,
      accessToken: 'at',
      refreshToken: null,
    })
  })

  it('ignores the refresh token when the config says it is not rotated', () => {
    const noRotate = { ...config, refreshTokenField: null }
    expect(parseRefreshAnswer(noRotate, { accessToken: 'at', refreshToken: 'rt' })).toMatchObject({
      refreshToken: null,
    })
  })

  it('names the field when the access token is missing or not a string — never a value', () => {
    const missing = parseRefreshAnswer(config, { token: 'secret-value' })
    expect(missing).toMatchObject({ ok: false })
    expect(!missing.ok && missing.error).toContain('"accessToken"')
    expect(!missing.ok && missing.error).toContain('found nothing')
    expect(JSON.stringify(missing)).not.toContain('secret-value')

    const wrongType = parseRefreshAnswer(config, { accessToken: 42 })
    expect(!wrongType.ok && wrongType.error).toContain('found a number')
    expect(parseRefreshAnswer(config, undefined).ok).toBe(false)
    expect(parseRefreshAnswer(config, { accessToken: '' }).ok).toBe(false)
    expect(parseRefreshAnswer(config, { accessToken: 'a\nb' }).ok).toBe(false)
  })

  it('rejects a refresh token that is present but unusable', () => {
    expect(parseRefreshAnswer(config, { accessToken: 'at', refreshToken: 7 }).ok).toBe(false)
  })

  it('reads own keys only', () => {
    const proto = { ...config, accessTokenField: '__proto__' }
    expect(parseRefreshAnswer(proto, {}).ok).toBe(false)
    const ctor = { ...config, accessTokenField: 'constructor.name' }
    expect(parseRefreshAnswer(ctor, {}).ok).toBe(false)
  })
})

describe('accessTokenHeader', () => {
  it('prefixes the token', () => {
    expect(accessTokenHeader(config, 'at')).toEqual({ name: 'Authorization', value: 'Bearer at' })
    expect(accessTokenHeader({ ...config, headerName: 'X-Token', headerPrefix: '' }, 'at')).toEqual(
      { name: 'X-Token', value: 'at' },
    )
  })
})

describe('proactiveRefreshDelayMs', () => {
  const now = new Date('2026-01-01T00:00:00Z')
  const nowSec = now.getTime() / 1000

  it('fires REFRESH_AHEAD_MS before a JWT exp', () => {
    const header = { name: 'Authorization', value: `Bearer ${jwt(nowSec + 600)}` }
    expect(proactiveRefreshDelayMs(header, now)).toBe(600_000 - REFRESH_AHEAD_MS)
  })

  it('never goes below the floor, even for an expired token', () => {
    const header = { name: 'Authorization', value: `Bearer ${jwt(nowSec - 600)}` }
    expect(proactiveRefreshDelayMs(header, now)).toBe(REFRESH_MIN_DELAY_MS)
  })

  it('is null for an opaque token or no header', () => {
    expect(proactiveRefreshDelayMs({ name: 'Authorization', value: 'Bearer opaque' }, now)).toBe(
      null,
    )
    expect(proactiveRefreshDelayMs(undefined, now)).toBeNull()
  })
})
