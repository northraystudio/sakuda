import tailwindcss from '@tailwindcss/vite'

export default defineNuxtConfig({
  compatibilityDate: '2026-08-30',
  modules: ['@nuxt/eslint', '@nuxt/test-utils/module'],
  css: ['~/assets/css/main.css'],
  vite: { plugins: [tailwindcss()] },
  typescript: { strict: true },
  app: {
    head: {
      title: 'sakuda',
      htmlAttrs: { lang: 'ja' },
      // Icon spec: DESIGN.md → component `favicon`. The tab icons
      // (rel="icon") are set by useScanFavicon() so they can turn gray mid-scan.
      link: [{ rel: 'apple-touch-icon', href: '/apple-touch-icon.png' }],
    },
  },
  nitro: { preset: 'node-server' },
})
