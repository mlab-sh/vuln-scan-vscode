import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer, IncomingHttpHeaders } from 'node:http'
import { AddressInfo } from 'node:net'
import { readFileSync } from 'node:fs'
import { ClientInfo, clientHeaders, formatStats, hostOf, optionsOn, statsEnabled } from '../src/api/identity'
import { scanLockfile } from '../src/api/client'
import { fetchCve } from '../src/api/intel'
import { lookup } from '../src/api/indicator'
import { DEFAULTS, MlabConfig, pickLayer } from '../src/configCore'
import { osName } from '../src/platform'

const VULN = 'https://vuln.mlab.sh/api/v2/scan'
const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}'

class MemStore {
  data: Record<string, unknown> = {}
  get<T>(key: string, fallback: T): T {
    return (this.data[key] as T) ?? fallback
  }
  async update(key: string, value: unknown): Promise<void> {
    this.data[key] = value
  }
}

const stores = () => ({ installStore: new MemStore(), projectStore: new MemStore() })

const info = (over: Partial<ClientInfo> = {}) => ({
  version: '1.5.0',
  stats: true,
  ...stores(),
  appName: 'Visual Studio Code',
  appVersion: '1.96.2',
  os: 'darwin',
  ...over,
})

test('a request to vuln.mlab.sh carries the User-Agent and every stats field', () => {
  const h = clientHeaders(VULN, 'auto', info())
  assert.equal(h['User-Agent'], 'mlab-vscode/1.5.0')
  assert.match(
    h['X-Mlab-Client'],
    new RegExp(`^v=1; iid=${UUID}; pid=${UUID}; host=vscode/1\\.96\\.2; os=darwin; trigger=auto$`),
  )
})

test('opts names the options in use, never a value', () => {
  const on = (over: Partial<MlabConfig>, token: boolean) => {
    const cfg = { ...DEFAULTS, ...over }
    return optionsOn((k) => cfg[k], token)
  }
  assert.deepEqual(on({}, false), ['auto-scan', 'cve-hover', 'analyze-selection'])
  const none = { autoScan: false, cveHover: false, analyzeSelection: false }
  assert.deepEqual(on(none, false), [])
  assert.deepEqual(on({ ...none, severityFloor: 'high' }, true), ['severity-floor', 'token'])

  const all = on({ severityFloor: 'high' }, true)
  assert.match(
    clientHeaders(VULN, 'auto', info({ opts: all }))['X-Mlab-Client'],
    /; opts=auto-scan,cve-hover,analyze-selection,severity-floor,token$/,
  )
  assert.doesNotMatch(clientHeaders(VULN, 'auto', info({ opts: [] }))['X-Mlab-Client'], /opts/)
})

test('ids are created once, then reused, and differ from each other', () => {
  const i = info()
  const first = clientHeaders(VULN, 'manual', i)['X-Mlab-Client']
  assert.equal(clientHeaders(VULN, 'manual', i)['X-Mlab-Client'], first)
  const [iid, pid] = [/iid=([^;]+)/, /pid=([^;]+)/].map((re) => re.exec(first)![1])
  assert.notEqual(iid, pid)
})

test('unknown fields are left out', () => {
  const h = clientHeaders(VULN, 'manual', info({ projectStore: undefined, appName: 'Acme Corp IDE', os: undefined }))
  assert.match(h['X-Mlab-Client'], new RegExp(`^v=1; iid=${UUID}; trigger=manual$`))
})

test('stats never go to another host, and no id is created for one', () => {
  for (const url of [
    'https://mlab.sh/api/v1',
    'https://vuln.acme.example/api/v2/scan',
    'https://vuln.mlab.sh.acme.example/api/v2/scan',
    'https://vuln.mlab.sh@acme.example/api/v2/scan',
    'http://vuln.mlab.sh/api/v2/scan',
  ]) {
    const i = { ...info(), ...stores() }
    assert.deepEqual(clientHeaders(url, 'auto', i), { 'User-Agent': 'mlab-vscode/1.5.0' }, url)
    assert.deepEqual([i.installStore.data, i.projectStore.data], [{}, {}], url)
  }
})

test('opted out: only the User-Agent is left, and no id is created', () => {
  const i = { ...info({ stats: false }), ...stores() }
  assert.deepEqual(clientHeaders(VULN, 'auto', i), { 'User-Agent': 'mlab-vscode/1.5.0' })
  assert.deepEqual([i.installStore.data, i.projectStore.data], [{}, {}])
})

test('any one switch turns stats off: the editor, the setting, MLAB_TELEMETRY', () => {
  assert.equal(statsEnabled(true, true, undefined), true)
  assert.equal(statsEnabled(false, true, undefined), false, 'editor telemetry off')
  assert.equal(statsEnabled(true, false, undefined), false, 'mlab.telemetry off')
  assert.equal(statsEnabled(true, 'false', undefined), false, 'a malformed setting is not a yes')
  for (const v of ['0', 'false', 'off', 'no', 'FALSE', 'Off', ' no ']) assert.equal(statsEnabled(true, true, v), false, v)
  for (const v of ['', '1', 'true', 'on', 'yes']) assert.equal(statsEnabled(true, true, v), true, v)
})

test('the telemetry setting: one false in any layer wins, other keys keep their priority', () => {
  const layers = [{ value: undefined }, { value: true }, { value: false }]
  assert.equal(pickLayer('telemetry', layers)?.value, false)
  assert.equal(pickLayer('autoScan', layers)?.value, true)
  assert.equal(pickLayer('telemetry', [{ value: undefined }, { value: true }])?.value, true)
  assert.equal(pickLayer('telemetry', [{ value: undefined }]), undefined)
})

test('values are sanitised, capped at 64 characters, and dropped when empty', () => {
  assert.equal(formatStats({ a: 'x; iid=evil\r\nZ é', b: '', c: undefined }), 'a=x--iid-evil--Z--')
  assert.equal(formatStats({ a: 'x'.repeat(100) }), `a=${'x'.repeat(64)}`)
  assert.equal(formatStats({ opts: 'x'.repeat(200) }), `opts=${'x'.repeat(160)}`)
})

test('known editors are recognised, builds included, and others are not guessed', () => {
  assert.equal(hostOf('Visual Studio Code - Insiders', '1.97.0-insider'), 'vscode/1.97.0-insider')
  assert.equal(hostOf('VSCodium', '1.96.2'), 'vscodium/1.96.2')
  assert.equal(hostOf('Cursor', '1.96.2'), 'cursor/1.96.2')
  assert.equal(hostOf('Windsurf', '1.96.2'), 'windsurf/1.96.2')
  assert.equal(hostOf('Acme Corp IDE', '1.96.2'), undefined)
})

test('the OS uses the contract names', () => {
  const want = { darwin: 'darwin', linux: 'linux', win32: 'windows' }[process.platform as string]
  assert.equal(osName(), want)
})

test('every API client puts the headers on the wire', async () => {
  const seen: Array<{ url: string; headers: IncomingHttpHeaders }> = []
  const server = createServer((req, res) => {
    seen.push({ url: req.url!, headers: req.headers })
    req.resume()
    res.setHeader('content-type', 'application/json')
    res.end(JSON.stringify({ count: 0, results: [], packages: [], cves: [] }))
  })
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r))
  try {
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const version = JSON.parse(readFileSync('package.json', 'utf8')).version
    const headers = { ...clientHeaders(base, 'manual', info({ version })), 'X-Mlab-Client': 'v=1' }
    const common = { headers, timeoutMs: 5000 }
    await scanLockfile({ ...common, apiUrl: `${base}/scan`, filename: 'go.sum', body: new Uint8Array([1]), token: 't' })
    await fetchCve('CVE-2021-44228', { ...common, origin: base })
    await lookup({ ...common, base, kind: 'ip', value: '8.8.8.8', key: 'k' })

    assert.equal(seen.length, 3)
    for (const { url, headers: got } of seen) {
      assert.equal(got['user-agent'], `mlab-vscode/${version}`, url)
      assert.equal(got['x-mlab-client'], 'v=1', url)
    }
    assert.equal(seen[0].headers.authorization, 'Bearer t', 'the token still goes with the scan')
    assert.equal(seen[2].headers.authorization, 'Bearer k', 'the key still goes with the lookup')
  } finally {
    server.close()
    server.closeAllConnections()
  }
})
