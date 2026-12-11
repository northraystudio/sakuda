import { afterEach, describe, expect, it, vi } from 'vitest'
import { mountSuspended, registerEndpoint } from '@nuxt/test-utils/runtime'
import { flushPromises } from '@vue/test-utils'
import { createError } from 'h3'
import { defineComponent, h } from 'vue'
import { useScanFavicon } from '~/composables/useScanFavicon'
import type { JobView } from '#shared/types/api'

const runningScan: JobView = {
  kind: 'scan',
  status: 'running',
  id: 'sc1',
  siteId: 's1',
  siteName: 'Alpha',
  createdAt: '2026-01-01T00:00:00.000Z',
  startedAt: '2026-01-01T00:00:01.000Z',
  engines: ['nuclei'],
}

async function mountWithFavicon() {
  let state: ReturnType<typeof useScanFavicon>['state'] | undefined
  const Host = defineComponent({
    setup() {
      state = useScanFavicon().state
      return () => h('div')
    },
  })
  const wrapper = await mountSuspended(Host)
  await flushPromises()
  if (!state) throw new Error('useScanFavicon did not run')
  return { wrapper, state }
}

afterEach(() => {
  vi.useRealTimers()
})

describe('useScanFavicon', () => {
  it('is scanning while /api/jobs lists a scan', async () => {
    registerEndpoint('/api/jobs', () => [runningScan])
    const { wrapper, state } = await mountWithFavicon()
    expect(state.value).toBe('scanning')
    wrapper.unmount()
  })

  it('is idle when the queue is empty', async () => {
    registerEndpoint('/api/jobs', () => [])
    const { wrapper, state } = await mountWithFavicon()
    expect(state.value).toBe('idle')
    wrapper.unmount()
  })

  it('drops back to idle when a later poll fails, instead of staying gray', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    let calls = 0
    registerEndpoint('/api/jobs', () => {
      calls++
      if (calls === 1) return [runningScan]
      throw createError({ statusCode: 500, statusMessage: 'boom' })
    })
    const { wrapper, state } = await mountWithFavicon()
    expect(state.value).toBe('scanning')

    await vi.advanceTimersByTimeAsync(5000)
    await flushPromises()
    expect(calls).toBeGreaterThan(1) // ofetch retries a failed GET once
    expect(state.value).toBe('idle')
    wrapper.unmount()
  })
})
