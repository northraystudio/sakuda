import { and, eq } from 'drizzle-orm'
import { join } from 'node:path'
import type { Env } from '../config/env'
import type { Db } from '../db/client'
import { engineRuns, findings, scans } from '../db/schema'
import { buildFingerprint } from '../domain/fingerprint'
import type { SiteCipher } from '../domain/headerCipher'
import { orderEngines } from '../engines'
import { EngineError, type EngineRunner } from '../engines/types'
import type { Logger } from '../lib/logger'
import {
  AUTH_CHECK_INTERVAL_MS,
  fetchAuthStatus,
  startAuthWatch,
  type AuthCheckConfig,
  type AuthCheckSend,
  type AuthWatch,
} from './authWatch'
import { findBlockedEntries } from './entryCheck'
import { loadSiteWithHeaders, storeRefreshedTokens } from './siteService'
import {
  createTokenRefresher,
  fetchTokenRefresh,
  type TokenRefresher,
  type TokenRefreshSend,
} from './tokenRefresher'
import type { Engine, ScanBlockedEntry, ScanTokenRefresh } from '#shared/types/api'
import { emptyCounts } from '#shared/utils/severity'

export interface ScanRunnerDeps {
  db: Db
  env: Env
  cipher: SiteCipher
  runners: Record<Engine, EngineRunner>
  logger: Logger
  now: () => Date
  id: () => string
  /** Auth check sender and interval (#74); defaults to a real fetch every
   * AUTH_CHECK_INTERVAL_MS. Tests inject a fake. */
  authCheck?: AuthCheckConfig
  /** Sender of the scan-start entry check (#82); defaults to the same real
   * fetch as the auth check. Tests inject a fake. */
  entryCheckSend?: AuthCheckSend
  /** Sender of token refreshes; defaults to a real JSON POST. Tests inject a fake. */
  tokenRefreshSend?: TokenRefreshSend
}

/** The abort reason the job loop uses when the user stops a scan (#74), so
 * the runner can tell it apart from a server shutdown. */
export const USER_CANCEL_REASON = 'cancelled by user'

function chunks<T>(arr: T[], size: number): T[][] {
  const out: T[][] = []
  for (let i = 0; i < arr.length; i += size) out.push(arr.slice(i, i + size))
  return out
}

/**
 * The scan's token refresher (null when the site has none), with every
 * result tallied on the scan row so the scan page can tell whether the
 * login was kept alive — and why not, when it was not.
 */
function startTokenRefresh(
  deps: ScanRunnerDeps,
  scanId: string,
  site: Parameters<typeof createTokenRefresher>[0]['site'],
  log: Logger,
): TokenRefresher | null {
  const { db } = deps
  const tally: ScanTokenRefresh = {
    succeeded: 0,
    failed: 0,
    lastAt: null,
    lastReason: null,
    lastError: null,
  }
  const record = (): void => {
    try {
      db.update(scans).set({ tokenRefresh: tally }).where(eq(scans.id, scanId)).run()
    } catch (e) {
      log.error({ err: e }, 'failed to record token refresh results on the scan')
    }
  }
  const refresher = createTokenRefresher({
    site,
    send: deps.tokenRefreshSend ?? fetchTokenRefresh(deps.env.localhostAlias),
    persist: (tokens) =>
      storeRefreshedTokens(
        { db, cipher: deps.cipher, now: deps.now, id: deps.id },
        site.id,
        tokens,
      ),
    logger: log,
    now: deps.now,
    onResult: (event) => {
      if (event.ok) tally.succeeded++
      else tally.failed++
      tally.lastAt = deps.now().toISOString()
      tally.lastReason = event.reason
      tally.lastError = event.ok ? null : (event.error ?? null)
      record()
    },
  })
  if (refresher) record()
  return refresher
}

export async function runScan(
  deps: ScanRunnerDeps,
  scanId: string,
  signal: AbortSignal,
): Promise<void> {
  const { db, logger } = deps
  const scan = db.select().from(scans).where(eq(scans.id, scanId)).get()
  if (!scan) {
    logger.error({ scanId }, 'scan vanished before run')
    return
  }
  // Idempotent: guards against a double call (e.g. the normal end-of-run
  // finish() followed by the crash handler below reaching for it too) so the
  // scan's terminal status is written at most once.
  let finished = false
  const finish = (status: 'done' | 'failed', error: string | null): void => {
    if (finished) return
    finished = true
    try {
      db.update(scans)
        .set({ status, error, finishedAt: deps.now().toISOString() })
        .where(eq(scans.id, scanId))
        .run()
    } catch (e) {
      logger.error({ scanId, err: e }, 'failed to write final scan status')
    }
  }
  try {
    const site = loadSiteWithHeaders(
      { db, cipher: deps.cipher, now: deps.now, id: deps.id },
      scan.siteId,
    )
    if (!site) {
      finish('failed', 'site was deleted before the scan started')
      return
    }
    if (site.requiresConfirmation && !site.nonLocalConfirmed) {
      finish('failed', 'site targets a non-local host without confirmation')
      return
    }
    const log = logger.child({ scanId, siteId: site.id })
    const cancelledByUser = (): boolean => signal.aborted && signal.reason === USER_CANCEL_REASON
    const refresher = startTokenRefresh(deps, scanId, site, log)
    // A cancel or a shutdown must not wait out an in-flight refresh's timeout:
    // stop() aborts the request, and every later refresh() resolves false.
    const stopRefresher = (): void => void refresher?.stop()
    if (signal.aborted) stopRefresher()
    else signal.addEventListener('abort', stopRefresher, { once: true })
    await refresher?.refresh('scan-start')
    const authWatch: AuthWatch | null = startAuthWatch({
      site,
      ...(refresher
        ? { headers: () => refresher.headers(), recover: () => refresher.refresh('login-rejected') }
        : {}),
      config: deps.authCheck ?? {
        send: fetchAuthStatus(deps.env.localhostAlias),
        intervalMs: AUTH_CHECK_INTERVAL_MS,
      },
      logger: log,
      now: deps.now,
      onLost: (lost) => {
        log.warn(
          { operation: 'authCheck', path: lost.path, status: lost.status },
          'login rejected mid-scan; results after this point may be unauthenticated',
        )
        try {
          db.update(scans).set({ authLost: lost }).where(eq(scans.id, scanId)).run()
        } catch (e) {
          log.error({ err: e }, 'failed to record lost login on the scan')
        }
      },
    })
    // Entry check (#82): every engine request goes to these entries, so a
    // block page there means the results are likely empty. Recorded as a
    // warning; the scan still runs (Stop scan is the user's call).
    const recordBlockedEntries = async (): Promise<void> => {
      let entries: ScanBlockedEntry[]
      try {
        entries = await findBlockedEntries({
          site,
          send: deps.entryCheckSend ?? fetchAuthStatus(deps.env.localhostAlias),
          logger: log,
          signal,
        })
      } catch (e) {
        // A warning, never a reason to fail the scan.
        log.warn(
          { operation: 'entryCheck', err: e instanceof Error ? e.message : String(e) },
          'entry check failed; the scan continues without it',
        )
        return
      }
      if (entries.length === 0) return
      log.warn(
        { operation: 'entryCheck', entries: entries.map((e) => e.entry) },
        'an entry answered a block page of something in front of the target; engine requests are likely blocked too',
      )
      try {
        db.update(scans)
          .set({ blockedBeforeApp: { detectedAt: deps.now().toISOString(), entries } })
          .where(eq(scans.id, scanId))
          .run()
      } catch (e) {
        log.error({ err: e }, 'failed to record blocked entries on the scan')
      }
    }
    let doneCount = 0
    let failedCount = 0
    let skippedCount = 0
    try {
      await recordBlockedEntries()
      for (const [index, engine] of orderEngines(scan.engines).entries()) {
        if (signal.aborted) {
          failedCount++
          break
        }
        // The scan-start refresh covers the first engine.
        if (refresher && index > 0) await refresher.refresh('engine-start')
        const runId = deps.id()
        const startedAt = deps.now().toISOString()
        db.insert(engineRuns)
          .values({
            id: runId,
            scanId,
            engine,
            status: 'running',
            startedAt,
            counts: emptyCounts(),
            meta: {},
            warnings: [],
          })
          .run()
        const workDir = join(deps.env.scansDir, scanId, engine)
        try {
          const out = await deps.runners[engine]({
            scanId,
            engine,
            site: refresher ? { ...site, headers: refresher.headers() } : site,
            workDir,
            env: deps.env,
            logger: log,
            signal,
            ...(refresher ? { liveAuth: refresher } : {}),
          })
          // A runner that skipped itself (e.g. dalfox with active checks off)
          // records a `skipped` run — neither a success nor a failure — so the
          // overall scan status is decided only by the engines that actually ran.
          const runStatus = out.skipped ? 'skipped' : 'done'
          db.transaction((tx) => {
            tx.update(engineRuns)
              .set({
                status: runStatus,
                finishedAt: deps.now().toISOString(),
                exitCode: out.exitCode,
                signal: out.signal,
                counts: out.counts,
                meta: out.meta,
                warnings: out.warnings,
              })
              .where(eq(engineRuns.id, runId))
              .run()
            for (const chunk of chunks(out.findings, 200))
              tx.insert(findings)
                .values(
                  chunk.map((f) => ({
                    id: deps.id(),
                    scanId,
                    engineRunId: runId,
                    ...f,
                    fingerprint: buildFingerprint(f),
                  })),
                )
                .run()
          })
          if (out.skipped) skippedCount++
          else doneCount++
          log.info(
            {
              engine,
              counts: out.counts,
              findings: out.findings.length,
              skipped: out.skipped === true,
            },
            out.skipped ? 'engine skipped' : 'engine done',
          )
        } catch (e) {
          const message = cancelledByUser()
            ? USER_CANCEL_REASON
            : e instanceof EngineError && e.runbook
              ? `${e.message}\nRunbook: ${e.runbook}`
              : e instanceof Error
                ? e.message
                : String(e)
          db.update(engineRuns)
            .set({ status: 'failed', finishedAt: deps.now().toISOString(), error: message })
            .where(eq(engineRuns.id, runId))
            .run()
          failedCount++
          if (cancelledByUser()) log.info({ engine }, 'engine stopped: cancelled by user')
          else log.error({ engine, err: e }, 'engine failed')
        }
      }
    } finally {
      await authWatch?.stop()
      await refresher?.stop()
    }
    if (cancelledByUser()) finish('failed', USER_CANCEL_REASON)
    else if (signal.aborted) finish('failed', 'aborted: server shutting down')
    // Every engine failed → the scan failed. But a scan whose only runs were
    // skipped (e.g. dalfox alone, active checks off) did not fail — it ran
    // nothing, and says so.
    else if (doneCount === 0 && failedCount === 0 && skippedCount > 0)
      finish('done', `all ${skippedCount} engine run(s) were skipped`)
    else if (doneCount === 0 && failedCount > 0 && skippedCount > 0)
      finish('failed', `${failedCount} engine run(s) failed, ${skippedCount} skipped`)
    else if (doneCount === 0) finish('failed', `all ${failedCount} engine run(s) failed`)
    else finish('done', failedCount ? `${failedCount} engine run(s) failed` : null)
  } catch (e) {
    // Anything outside the per-engine loop (loadSiteWithHeaders/cipher.open
    // throwing DecryptError on a rotated key or corrupt envelope, a DB error,
    // etc.) must still leave the scan in a terminal state — otherwise it is
    // stuck `running` forever and the site can never be scanned again
    // (createScan rejects while an active scan exists, and the cancel
    // endpoint only reaches a scan the job loop is running).
    const message = e instanceof Error ? e.message : String(e)
    logger.error({ scanId, err: e }, 'scan runner crashed')
    try {
      db.update(engineRuns)
        .set({
          status: 'failed',
          finishedAt: deps.now().toISOString(),
          error: 'scan runner crashed',
        })
        .where(and(eq(engineRuns.scanId, scanId), eq(engineRuns.status, 'running')))
        .run()
    } catch (e2) {
      logger.error({ scanId, err: e2 }, 'failed to mark stuck engine runs failed after crash')
    }
    finish('failed', `scan runner crashed: ${message}`)
  }
}
