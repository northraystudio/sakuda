import { z } from 'zod'

/** A dot path into a JSON object (`accessToken`, `data.tokens.access`): the
 * key the refresh token is sent under and the keys the new tokens are read
 * from. Plain names only — no array indexes, no expressions. */
const FieldPath = z
  .string()
  .trim()
  .min(1)
  .max(200)
  .regex(/^[\w$-]+(\.[\w$-]+)*$/, 'must be a key or a dot path such as "data.accessToken"')

/** `/path` on the front base URL or `api:/path` on the API base URL — the
 * same form as the login check path, so the refresh request can never leave
 * the site's own origins. */
export const SitePathSchema = z
  .string()
  .trim()
  .max(2_000)
  .regex(/^(api:)?\/\S*$/, 'must be "/path" or "api:/path"')

/**
 * How sakuda refreshes a site's access token during a scan (JSON → JSON):
 * it POSTs `{ <requestField>: <refresh token> }` to `path`, reads the new
 * access token from `accessTokenField` of the JSON answer and writes it to
 * the header `headerName` as `<headerPrefix><token>`. When the answer also
 * carries `refreshTokenField`, that rotated refresh token is kept for the
 * next refresh. None of this is secret; the refresh token itself is stored
 * encrypted, apart from this config.
 */
export const TokenRefreshConfigSchema = z.object({
  path: SitePathSchema,
  requestField: FieldPath.default('refreshToken'),
  accessTokenField: FieldPath.default('accessToken'),
  /** null → the endpoint does not rotate the refresh token. */
  refreshTokenField: z
    .preprocess((v) => (typeof v === 'string' && v.trim() === '' ? null : v), FieldPath.nullable())
    .default('refreshToken'),
  headerName: z
    .string()
    .min(1)
    .regex(/^[^\s:]+$/, 'header name must not contain whitespace or ":"')
    .default('Authorization'),
  headerPrefix: z
    .string()
    .max(50)
    .regex(/^[^\r\n]*$/, 'header prefix must not contain CR/LF')
    .default('Bearer '),
})

export type TokenRefreshConfig = z.infer<typeof TokenRefreshConfigSchema>

/** The refresh token as the site form sends it — write-only, like header values. */
export const RefreshTokenSchema = z
  .string()
  .min(1)
  .max(10_000)
  .regex(/^[^\r\n]*$/, 'refresh token must not contain CR/LF')
