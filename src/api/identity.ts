// Tells the mlab servers which client is calling: `User-Agent` on every request
// and, unless the user turned it off, usage stats in `X-Mlab-Client`. The format
// is shared by every mlab client (docs/client-telemetry.md in vuln.mlab.sh).
//
// No `vscode` import, so it stays unit testable: ../identity.ts passes values in.

import type { Store } from '../cache'
import type { MlabConfig } from '../configCore'
import { randomUUID } from '../platform'

const INSTALL_KEY = 'mlab.installId'
const PROJECT_KEY = 'mlab.projectId'

/** The only host that gets usage stats, so a self-hosted instance never does. */
const STATS_ORIGIN = 'https://vuln.mlab.sh'

export type Trigger = 'auto' | 'manual'

export interface ClientInfo {
  version: string
  /** False when any opt-out is set: no usage stats, and no id is created. */
  stats: boolean
  installStore: Store
  /** Absent when no folder is open: there is no project to count. */
  projectStore?: Store
  appName: string
  appVersion: string
  os?: string
  /** Names of the options turned on, see `optionsOn`. */
  opts?: string[]
}

/** Names of the options in use, never their values. `token` is only known, so only reported, on scans. */
export function optionsOn(get: <K extends keyof MlabConfig>(key: K) => MlabConfig[K], hasToken: boolean): string[] {
  const on: Array<[string, boolean]> = [
    ['auto-scan', get('autoScan')],
    ['cve-hover', get('cveHover')],
    ['analyze-selection', get('analyzeSelection')],
    ['severity-floor', get('severityFloor') !== 'any'],
    ['token', hasToken],
  ]
  return on.filter(([, active]) => active).map(([name]) => name)
}

/** Any one switch is enough: the editor's own, `mlab.telemetry`, or `MLAB_TELEMETRY`. */
export function statsEnabled(editorSwitch: boolean, setting: unknown, env: string | undefined): boolean {
  return editorSwitch && setting === true && !/^(0|false|off|no)$/i.test(env?.trim() ?? '')
}

// Known editors only. The name can be customised (code-server's `--app-name`),
// often with an organisation's name, so an unknown one is left out.
const HOSTS: Array<[RegExp, string]> = [
  [/^visual studio code\b/i, 'vscode'],
  [/^vscodium\b/i, 'vscodium'],
  [/^cursor\b/i, 'cursor'],
  [/^windsurf\b/i, 'windsurf'],
]

export function hostOf(appName: string, appVersion: string): string | undefined {
  const name = HOSTS.find(([re]) => re.test(appName))?.[1]
  return name && `${name}/${appVersion}`
}

/** `key=value` pairs. Unknown fields are left out, characters the server drops become `-`. */
export function formatStats(fields: Record<string, string | undefined>): string {
  return Object.entries(fields)
    .filter(([, v]) => v)
    .map(([k, v]) => `${k}=${v!.replace(/[^A-Za-z0-9._/+,-]/g, '-').slice(0, k === 'opts' ? 160 : 64)}`)
    .join('; ')
}

function idIn(store: Store, key: string): string {
  const known = store.get(key, '')
  if (known) return known
  const id = randomUUID()
  void store.update(key, id)
  return id
}

/** The headers that identify this client on a request to `url`. */
export function clientHeaders(url: string, trigger: Trigger, info: ClientInfo): Record<string, string> {
  const headers: Record<string, string> = { 'User-Agent': `mlab-vscode/${info.version}` }
  if (info.stats && new URL(url).origin === STATS_ORIGIN) {
    headers['X-Mlab-Client'] = formatStats({
      v: '1',
      iid: idIn(info.installStore, INSTALL_KEY),
      pid: info.projectStore && idIn(info.projectStore, PROJECT_KEY),
      host: hostOf(info.appName, info.appVersion),
      os: info.os,
      trigger,
      opts: info.opts?.join(','),
    })
  }
  return headers
}
