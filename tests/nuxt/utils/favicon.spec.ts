import { describe, expect, it } from 'vitest'
import { faviconLinks, hasActiveScan } from '~/utils/favicon'
import type { JobView } from '#shared/types/api'

function job(kind: JobView['kind'], status: JobView['status']): JobView {
  return {
    kind,
    status,
    id: `${kind}-${status}`,
    siteId: 's1',
    siteName: 'Alpha',
    createdAt: '2026-01-01T00:00:00.000Z',
    startedAt: status === 'running' ? '2026-01-01T00:00:01.000Z' : null,
  }
}

describe('faviconLinks', () => {
  it('points at the red icons when idle', () => {
    expect(faviconLinks('idle').map((l) => l.href)).toEqual(['/favicon.ico', '/favicon.svg'])
  })

  it('points at the gray icons while scanning, under the same keys', () => {
    const idle = faviconLinks('idle')
    const scanning = faviconLinks('scanning')
    expect(scanning.map((l) => l.href)).toEqual(['/favicon-scanning.ico', '/favicon-scanning.svg'])
    expect(scanning.map((l) => l.key)).toEqual(idle.map((l) => l.key))
  })
})

describe('hasActiveScan', () => {
  it('is false for an empty queue', () => {
    expect(hasActiveScan([])).toBe(false)
  })

  it('is true for a running or a queued scan', () => {
    expect(hasActiveScan([job('scan', 'running')])).toBe(true)
    expect(hasActiveScan([job('scan', 'queued')])).toBe(true)
  })

  it('ignores discovery jobs', () => {
    expect(hasActiveScan([job('discovery', 'running'), job('discovery', 'queued')])).toBe(false)
  })
})
