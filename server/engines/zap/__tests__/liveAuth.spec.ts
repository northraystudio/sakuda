import { describe, expect, it } from 'vitest'
import { Script } from 'node:vm'
import { parseEnv } from '../../../config/env'
import { buildLiveAuthScript, zapLiveAuth } from '../liveAuth'
import { buildZapFePlan } from '../plan'

const env = parseEnv({ SAKUDA_ENCRYPTION_KEY: Buffer.alloc(32, 1).toString('base64') })
const headers = [
  { name: 'Authorization', value: 'Bearer stale' },
  { name: 'Cookie', value: 'sid=1' },
]

describe('buildLiveAuthScript', () => {
  it('is valid JavaScript with both httpsender hooks, and quotes the path safely', () => {
    const src = buildLiveAuthScript('/zap/wrk/it\'s "here"/live-auth.json')
    expect(() => new Script(src)).not.toThrow()
    expect(src).toContain('function sendingRequest(msg, initiator, helper)')
    expect(src).toContain('function responseReceived(msg, initiator, helper)')
    expect(src).toContain(JSON.stringify('/zap/wrk/it\'s "here"/live-auth.json'))
  })
})

describe('zapLiveAuth', () => {
  it('passes every header to the replacer when the scan has no token refresh', async () => {
    const live = zapLiveAuth(undefined, headers, env, '/w')
    expect(live.replacerHeaders).toEqual(headers)
    expect(live.script).toBeUndefined()
    expect(live.extraFiles).toEqual({})
    expect(await live.around(async () => 'ran')).toBe('ran')
  })

  it('leaves the live header (any case) to the script', () => {
    const live = zapLiveAuth(
      {
        headerName: 'authorization',
        headers: () => [],
        refresh: async () => true,
        liveHeaderFile: async () => async () => {},
      },
      headers,
      env,
      '/w',
    )
    expect(live.replacerHeaders).toEqual([{ name: 'Cookie', value: 'sid=1' }])
    expect(live.script).toMatchObject({ name: 'sakuda-live-auth', file: '/w/live-auth.js' })
    expect(Object.keys(live.extraFiles)).toEqual(['live-auth.js'])
  })

  it('releases the header file after a failing run', async () => {
    let released = false
    const live = zapLiveAuth(
      {
        headerName: 'Authorization',
        headers: () => [],
        refresh: async () => true,
        liveHeaderFile: async () => async () => {
          released = true
        },
      },
      headers,
      env,
      '/w',
    )
    await expect(
      live.around(async () => {
        throw new Error('zap crashed')
      }),
    ).rejects.toThrow('zap crashed')
    expect(released).toBe(true)
  })
})

describe('buildZapFePlan with a live auth script', () => {
  it('registers and enables the httpsender script before any job sends a request', () => {
    const plan = buildZapFePlan({
      context: { name: 'sakuda', urls: ['http://h/'], includePaths: [], excludePaths: [] },
      seedUrls: ['http://h/'],
      browserScript: { file: '/w/b.js', name: 'b', engine: 'e' },
      liveAuthScript: { file: '/w/live-auth.js', name: 'sakuda-live-auth', engine: 'g' },
      spiderMaxMinutes: 1,
      ajaxMaxMinutes: 1,
      passiveMaxMinutes: 1,
      reportDir: '/w/',
    })
    // as: the plan's jobs are plain objects; narrow just enough to read them
    const jobs = plan.jobs as Array<{ type: string; parameters: Record<string, unknown> }>
    expect(jobs.slice(1, 3)).toEqual([
      {
        type: 'script',
        parameters: {
          action: 'add',
          type: 'httpsender',
          engine: 'g',
          name: 'sakuda-live-auth',
          file: '/w/live-auth.js',
        },
      },
      {
        type: 'script',
        parameters: { action: 'enable', type: 'httpsender', name: 'sakuda-live-auth' },
      },
    ])
    expect(jobs.findIndex((j) => j.type === 'spider')).toBeGreaterThan(2)
  })
})
