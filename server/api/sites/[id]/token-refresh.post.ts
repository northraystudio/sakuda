import { defineEventHandler } from 'h3'
import { getEnv } from '../../../config/env'
import { siteDeps } from '../../../lib/deps'
import { requireParam, toHttpError } from '../../../lib/http'
import { logger } from '../../../lib/logger'
import { fetchTokenRefresh, refreshSiteToken } from '../../../services/tokenRefresher'
import type { TokenRefreshResult } from '#shared/types/api'

/** The edit form's **Refresh now**: one token refresh with the saved
 * settings, stored on success. The answer never carries a token. */
export default defineEventHandler(async (event): Promise<TokenRefreshResult> => {
  const id = requireParam(event, 'id')
  try {
    return await refreshSiteToken(
      { site: siteDeps(), send: fetchTokenRefresh(getEnv().localhostAlias), logger },
      id,
    )
  } catch (e) {
    toHttpError(e)
  }
})
