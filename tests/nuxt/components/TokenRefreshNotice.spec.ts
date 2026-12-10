import { describe, expect, it } from 'vitest'
import { mountSuspended } from '@nuxt/test-utils/runtime'
import TokenRefreshNotice from '~/components/scan/TokenRefreshNotice.vue'

describe('TokenRefreshNotice', () => {
  it('shows a quiet tally when every refresh worked', async () => {
    const wrapper = await mountSuspended(TokenRefreshNotice, {
      props: {
        tokenRefresh: {
          succeeded: 3,
          failed: 0,
          lastAt: '2026-01-01T00:00:00.000Z',
          lastReason: 'expiring',
          lastError: null,
        },
      },
    })
    const notice = wrapper.find('[data-testid="token-refresh-notice"]')
    expect(notice.text()).toContain('3 succeeded, 0 failed')
    expect(notice.text()).toContain('before the token expired')
    expect(notice.attributes('role')).toBe('status')
    expect(notice.classes()).toContain('border-success')
    expect(wrapper.find('[data-testid="token-refresh-error"]').exists()).toBe(false)
  })

  it('alerts with the latest error when a refresh failed', async () => {
    const wrapper = await mountSuspended(TokenRefreshNotice, {
      props: {
        tokenRefresh: {
          succeeded: 1,
          failed: 1,
          lastAt: '2026-01-01T00:00:00.000Z',
          lastReason: 'engine-start',
          lastError: 'token refresh endpoint /auth/refresh answered 401',
        },
      },
    })
    const notice = wrapper.find('[data-testid="token-refresh-notice"]')
    expect(notice.attributes('role')).toBe('alert')
    expect(notice.classes()).toContain('border-sale')
    expect(wrapper.find('[data-testid="token-refresh-error"]').text()).toContain('answered 401')
  })
})
