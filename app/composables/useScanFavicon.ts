import type { JobView } from '#shared/types/api'
import { faviconLinks, hasActiveScan, type FaviconState } from '~/utils/favicon'

const POLL_INTERVAL_MS = 5000
const REQUEST_TIMEOUT_MS = 10_000

/** Swaps the tab icon to the gray "scanning" variant while any scan is
 * queued or running, on every page, so the tab can be told apart without
 * opening it. Polls `/api/jobs` (the same source as JobQueuePanel) on a
 * never-terminal loop that stops on unmount. If a poll fails, usePolling
 * stops and the icon falls back to `idle`: the icon never claims a scan it
 * can no longer confirm. */
export function useScanFavicon() {
  const polling = usePolling<JobView[]>(
    () => $fetch<JobView[]>('/api/jobs', { timeout: REQUEST_TIMEOUT_MS }),
    () => false,
    { intervalMs: POLL_INTERVAL_MS },
  )

  const state = computed<FaviconState>(() =>
    polling.error.value === null && hasActiveScan(polling.state.value ?? []) ? 'scanning' : 'idle',
  )

  useHead({ link: computed(() => faviconLinks(state.value)) })
  onMounted(() => polling.start())

  return { state, error: polling.error }
}
