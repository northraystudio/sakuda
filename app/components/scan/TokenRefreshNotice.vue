<script setup lang="ts">
import type { ScanTokenRefresh, TokenRefreshReason } from '#shared/types/api'

/** How the scan kept its access token fresh: a quiet tally when every
 * refresh worked, an alert with the latest error when one failed. */
const props = defineProps<{ tokenRefresh: ScanTokenRefresh }>()

const REASON_LABEL: Record<TokenRefreshReason, string> = {
  'scan-start': 'at scan start',
  'engine-start': 'before an engine',
  'phase-start': 'before a nuclei phase',
  expiring: 'before the token expired',
  'login-rejected': 'after the login check was rejected',
}

const failing = computed(() => props.tokenRefresh.lastError !== null)
const lastAt = computed(() =>
  props.tokenRefresh.lastAt ? new Date(props.tokenRefresh.lastAt).toLocaleString() : null,
)
</script>

<template>
  <div
    data-testid="token-refresh-notice"
    :role="failing ? 'alert' : 'status'"
    class="bg-soft-cloud text-caption-md text-ink border-l-4 px-4 py-2"
    :class="failing ? 'border-sale' : 'border-success'"
  >
    Token refresh: {{ tokenRefresh.succeeded }} succeeded, {{ tokenRefresh.failed }} failed<span
      v-if="lastAt && tokenRefresh.lastReason"
      >, last {{ REASON_LABEL[tokenRefresh.lastReason] }} at {{ lastAt }}</span
    >.
    <span v-if="tokenRefresh.lastError" data-testid="token-refresh-error">
      {{ tokenRefresh.lastError }}
    </span>
  </div>
</template>
