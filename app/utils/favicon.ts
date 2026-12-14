import type { JobView } from '#shared/types/api'

/** Which tab icon to show. Spec: DESIGN.md → `favicon` / `favicon-scanning`. */
export type FaviconState = 'idle' | 'scanning'

const FILE_SUFFIX: Record<FaviconState, string> = {
  idle: '',
  scanning: '-scanning',
}

/** `<link rel="icon">` entries for `useHead`. The fixed keys let a later
 * call replace these entries instead of appending a second set. */
export function faviconLinks(state: FaviconState) {
  const suffix = FILE_SUFFIX[state]
  // as const: useHead types `rel` as a union of literals; a widened `string` is rejected.
  return [
    { key: 'favicon-ico', rel: 'icon' as const, href: `/favicon${suffix}.ico`, sizes: '48x48' },
    {
      key: 'favicon-svg',
      rel: 'icon' as const,
      href: `/favicon${suffix}.svg`,
      type: 'image/svg+xml',
    },
  ]
}

/** A scan counts as "in progress" from the moment it is queued until it
 * leaves `/api/jobs` (done or failed). Discovery jobs are not scans. */
export function hasActiveScan(jobs: readonly JobView[]): boolean {
  return jobs.some((job) => job.kind === 'scan')
}
