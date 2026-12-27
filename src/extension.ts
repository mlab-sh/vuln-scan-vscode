import * as vscode from 'vscode'
import {
  basenameOf,
  detectFormat,
  excludeGlob,
  isSupportedLockfile,
  lockfileGlob,
} from './detect'
import { ReportPanel } from './views/reportPanel'
import { HomePanel, onSettingsWritten } from './views/homePanel'
import { FindingsTree } from './views/findingsTree'
import { LockfileDecorations } from './views/decorations'
import { ScanCache, hashOf, keyOf, worstOf } from './cache'
import { IntelCache } from './intelCache'
import { fetchMany } from './api/intel'
import { CveHover } from './views/cveHover'
import { IndicatorPanel } from './views/indicatorPanel'
import { FindingPanel } from './views/findingPanel'
import { locateLine } from './diagnosticsCore'
import { Finding } from './api/types'
import { lookup, quotaLine, webUrlFor, IndicatorError } from './api/indicator'
import { clean, detectKind, isSupported, costsQuota, opensInBrowser, kindLabel, MAX_LENGTH } from './ioc'
import { AutoScanner } from './autoscan'
import { dropGitIgnored } from './gitignore'
import { LockfileDiagnostics } from './diagnostics'
import * as config from './config'
import * as identity from './identity'
import type { Trigger } from './api/identity'
import { scanLockfile, ScanError, summarize, ScanOutcome } from './api/client'

// ─────────────────────────────────────────────────────────────────────────────
// Non-negotiable rule: NOTHING is uploaded without the user's agreement.
// Auto scanning is allowed and is on by default, but every path to the network
// goes through ensurePrivacyConsent(), so until the user has agreed once the
// watcher produces no traffic at all. activate() still makes zero network calls,
// and a cached result never re-uploads anything. Automatic scans are also
// silent: they never open the report panel and never raise a notification.
// ─────────────────────────────────────────────────────────────────────────────

const TOKEN_KEY = 'mlab.apiToken'
const PRIVACY_KEY = 'mlab.privacyConsent'
/** The mlab platform key. A different credential from the scan token above. */
const PLATFORM_KEY = 'mlab.platformKey'

let output: vscode.OutputChannel
let ctx: vscode.ExtensionContext
let tree: FindingsTree
let view: vscode.TreeView<unknown>
let statusItem: vscode.StatusBarItem
let cache: ScanCache
let decorations: LockfileDecorations
let autoScanner: AutoScanner
let diagnostics: LockfileDiagnostics
let intelCache: IntelCache

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  ctx = context
  identity.init(context)
  // The `.mlab` files are read asynchronously, so load them before anything
  // below asks for a setting.
  await config.load()
  output = vscode.window.createOutputChannel('mlab')
  context.subscriptions.push(output)

  tree = new FindingsTree()
  view = vscode.window.createTreeView('mlab.findings', { treeDataProvider: tree })
  statusItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 10)
  statusItem.command = 'mlab.findings.focus'
  context.subscriptions.push(statusItem)
  context.subscriptions.push(view)

  diagnostics = new LockfileDiagnostics()
  context.subscriptions.push(diagnostics)

  intelCache = new IntelCache(context.globalState)
  // Works on any file: CVE ids turn up in comments and changelogs, not just
  // in the lockfiles this extension scans. Any scheme too, so github.dev
  // (`vscode-vfs`) and vscode.dev folders are covered.
  context.subscriptions.push(vscode.languages.registerHoverProvider('*', new CveHover(intelCache)))

  cache = new ScanCache(context.globalState)
  // Drop anything past retention as soon as the cache is opened, so storage does
  // not carry results from projects that have not been touched in a month.
  void cache.prune().then((n) => {
    if (n > 0) output.appendLine(`[cache] pruned ${n} entr${n === 1 ? 'y' : 'ies'} past retention`)
  })
  decorations = new LockfileDecorations(tree)
  context.subscriptions.push(vscode.window.registerFileDecorationProvider(decorations))

  autoScanner = new AutoScanner(async (uri) => {
    if (config.get('ignoreGitIgnored') === true && (await dropGitIgnored([uri])).length === 0) {
      output.appendLine(`[auto] ${basenameOf(uri.fsPath)}: skipped, ignored by git`)
      return
    }
    void checkLockfile(uri, { auto: true })
  })
  context.subscriptions.push(autoScanner)
  autoScanner.sync()
  // `.mlab` files live outside the VS Code config system, so the page tells us
  // directly when one is written.
  const onSettingsChanged = () => {
    // The menu entry is gated on a context key, which has to be kept in step
    // with the setting by hand: `when` clauses cannot read configuration.
    void vscode.commands.executeCommand(
      'setContext',
      'mlab.analyzeSelection',
      config.get('analyzeSelection') === true && !config.isDisabled(),
    )
    void vscode.commands.executeCommand('setContext', 'mlab.disabled', config.isDisabled())
    autoScanner.sync()
    // Every result surface is rebuilt from the cache, so `disable`, the ignore
    // list, the gitignore filter and the severity floor all apply at once, and
    // undoing any of them brings results back without a rescan.
    void rehydrate()
    void HomePanel.refresh()
  }
  onSettingsWritten(onSettingsChanged)
  // Also restores the previous results from the cache straight away, with no
  // network call, so a lockfile that was vulnerable when the window closed
  // comes back red and listed rather than looking clean until the next scan.
  onSettingsChanged()
  // `.mlab` files are edited by hand too, and no configuration event fires then.
  context.subscriptions.push(config.watch(onSettingsChanged))
  context.subscriptions.push(
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (!e.affectsConfiguration('mlab')) return
      onSettingsChanged()
    }),
  )

  const register = (id: string, fn: (...args: any[]) => any) =>
    context.subscriptions.push(vscode.commands.registerCommand(id, fn))

  // The Explorer and editor menus pass a Uri, the sidebar passes its tree node.
  type Target = vscode.Uri | { key: string }
  const targetOf = (arg?: Target) => (!arg || arg instanceof vscode.Uri ? arg : uriOf(arg.key))

  register('mlab.checkLockfile', (arg?: Target) => checkLockfile(targetOf(arg)))
  register('mlab.scanWorkspace', () => scanWorkspace())
  register('mlab.rescan', () => rescan())
  register('mlab.clearResults', () => void clearResults())
  register('mlab.setToken', () => setToken())
  register('mlab.clearToken', () => clearToken())
  register('mlab.showReport', (arg?: Target) => showReport(targetOf(arg)))
  register('mlab.openLockfile', (arg?: Target) => {
    const uri = targetOf(arg)
    if (uri) vscode.commands.executeCommand('vscode.open', uri)
  })
  register('mlab.showFinding', (f: Finding, lockfile?: vscode.Uri) =>
    FindingPanel.show(ctx.extensionUri, f, lockfile),
  )
  // Reached from the finding panel's command link, so arguments are plain JSON.
  register('mlab.revealFinding', async (uri: string, name: string, version: string) => {
    const doc = await vscode.workspace.openTextDocument(vscode.Uri.parse(uri))
    const hit = locateLine(doc.getText(), name, version)
    const range = new vscode.Range(hit.line, hit.col, hit.line, hit.endCol)
    await vscode.window.showTextDocument(doc, { selection: range, viewColumn: vscode.ViewColumn.Beside })
  })
  register('mlab.analyzeSelection', () => void analyzeSelection())
  register('mlab.openHome', () => HomePanel.show(ctx))
  register('mlab.createOverrideFile', () => config.openOverrideFile())
  register('mlab.openSettings', () =>
    vscode.commands.executeCommand('workbench.action.openSettings', 'mlab.'),
  )
  register('mlab.manageToken', () => HomePanel.show(ctx))

  // Make the empty state explicit rather than relying on an unset context key,
  // so the Rescan and Clear buttons are hidden until there is something to act on.
  syncView()
}

/**
 * Repopulate the tree and the Explorer marks from the cache.
 *
 * The cache is global (it survives across windows and projects), so entries are
 * filtered to the folders actually open here. Without that, opening project B
 * would list project A's findings. Entries whose lockfile is gone from an open
 * folder are pruned, so a deleted lockfile does not linger forever.
 */
async function rehydrate(): Promise<number> {
  const live: vscode.Uri[] = []
  if (!config.isDisabled()) {
    for (const key of cache.paths()) {
      const uri = uriOf(key)
      if (!vscode.workspace.getWorkspaceFolder(uri)) continue
      try {
        await vscode.workspace.fs.stat(uri)
      } catch {
        await cache.forget(key)
        continue
      }
      live.push(uri)
    }
  }
  const kept = config.get('ignoreGitIgnored') === true ? await dropGitIgnored(live) : live

  const entries = []
  for (const uri of kept) {
    const entry = cache.peek(keyOf(uri))
    if (entry) entries.push({ uri, filename: entry.filename, outcome: config.visible(entry.outcome) })
  }
  tree.replaceAll(entries)
  diagnostics.clear()
  for (const e of entries) await setDiagnosticsFor(e.uri, e.outcome)
  syncView()
  decorations.refresh()
  return entries.length
}

/** Inverse of keyOf: a plain path is a local file, anything else a full URI. */
function uriOf(key: string): vscode.Uri {
  return /^[a-z][a-z0-9+.-]+:\/\//i.test(key) ? vscode.Uri.parse(key) : vscode.Uri.file(key)
}

/**
 * Publish diagnostics for a lockfile we are not currently scanning, so it needs
 * to read the file back. Failures are silent: a missing lockfile just means no
 * squiggles, never an error popup.
 */
async function setDiagnosticsFor(uri: vscode.Uri, outcome: ScanOutcome): Promise<void> {
  try {
    const body = await vscode.workspace.fs.readFile(uri)
    diagnostics.set(uri, new TextDecoder().decode(body), outcome)
  } catch {
    // The file is gone or unreadable; nothing to anchor a diagnostic on.
  }
}

/** Keep the view badge and title in step with what the tree holds. */
function syncView(): void {
  const n = tree.totalFindings
  view.badge = n > 0 ? { value: n, tooltip: `${n} finding${n === 1 ? '' : 's'}` } : undefined
  vscode.commands.executeCommand('setContext', 'mlab.hasResults', !tree.isEmpty)

  // Status bar: only once something was scanned, so an untouched workspace
  // stays quiet. Colored like the Explorer marks.
  if (tree.isEmpty) {
    statusItem.hide()
    return
  }
  const findings = tree.scannedUris().flatMap((u) => tree.get(u)?.outcome.findings ?? [])
  const worst = worstOf({ findings } as ScanOutcome)
  statusItem.text = `$(shield) ${n}`
  statusItem.tooltip =
    n > 0
      ? `mlab: ${n} known vulnerabilit${n === 1 ? 'y' : 'ies'}, worst is ${worst}. Click to see them.`
      : 'mlab: no known vulnerabilities in the scanned lockfiles.'
  statusItem.backgroundColor =
    worst === 'critical' || worst === 'high'
      ? new vscode.ThemeColor('statusBarItem.errorBackground')
      : worst === 'medium'
        ? new vscode.ThemeColor('statusBarItem.warningBackground')
        : undefined
  statusItem.show()
}

export function deactivate(): void {
  // Disposables are handled via context.subscriptions.
}

// ── The one scan primitive ───────────────────────────────────────────────────
// Every caller goes through this: the command, the file watcher and the
// workspace sweep. Keeping one implementation is what guarantees that the cache
// is always consulted first and that consent is always checked before anything
// leaves the machine.

interface ScanOpts {
  /** True when the file watcher triggered this, not the user. */
  auto?: boolean
  /** Suppresses the report panel and per file notifications (workspace sweep). */
  batch?: boolean
  /** Lets a batch caller cancel the whole run. */
  signal?: AbortSignal
}

type ScanResult =
  | { kind: 'cached'; outcome: ScanOutcome }
  | { kind: 'scanned'; outcome: ScanOutcome }
  | { kind: 'skipped'; reason: 'unsupported' | 'untrusted' | 'no-consent' | 'unreadable' | 'disabled' }
  | { kind: 'failed'; error: unknown }

async function performScan(uri: vscode.Uri, opts: ScanOpts): Promise<ScanResult> {
  const auto = opts.auto === true
  const quiet = auto || opts.batch === true
  const filename = basenameOf(uri.fsPath)

  if (config.isDisabled()) return { kind: 'skipped', reason: 'disabled' }
  if (!isSupportedLockfile(uri.fsPath)) return { kind: 'skipped', reason: 'unsupported' }
  if (!vscode.workspace.isTrusted) return { kind: 'skipped', reason: 'untrusted' }

  // Read first: the cache is keyed on content, so an unchanged lockfile costs
  // nothing at all, no consent prompt and no request.
  let body: Uint8Array
  try {
    body = await vscode.workspace.fs.readFile(uri)
  } catch (err) {
    output.appendLine(`[error] ${filename}: unreadable: ${err instanceof Error ? err.message : err}`)
    return { kind: 'skipped', reason: 'unreadable' }
  }
  const hash = await hashOf(body)
  const text = new TextDecoder().decode(body)

  const hit = cache.lookup(keyOf(uri), hash)
  if (hit) {
    const shown = config.visible(hit.outcome)
    publish(uri, filename, text, shown)
    output.appendLine(`[cache] ${filename}: ${summarize(shown)} (unchanged since last scan)`)
    return { kind: 'cached', outcome: shown }
  }

  // Only now does anything leave the machine, so this is where consent belongs.
  // An automatic scan never shows the modal: without prior consent it does
  // nothing at all.
  if (auto) {
    if (!ctx.globalState.get<boolean>(PRIVACY_KEY)) {
      output.appendLine(`[auto] ${filename}: skipped, privacy consent not given yet`)
      return { kind: 'skipped', reason: 'no-consent' }
    }
  } else if (!(await ensurePrivacyConsent())) {
    return { kind: 'skipped', reason: 'no-consent' }
  }

  const controller = new AbortController()
  const panel = quiet ? undefined : ReportPanel.show(ctx.extensionUri)
  // Claiming the panel cancels whatever scan was showing, and hands back a token
  // so a superseded scan cannot write its result over a newer one.
  const panelToken = panel?.begin(filename, () => controller.abort())
  if (opts.signal) {
    if (opts.signal.aborted) controller.abort()
    else opts.signal.addEventListener('abort', () => controller.abort(), { once: true })
  }

  const trigger: Trigger = auto ? 'auto' : 'manual'
  const label = auto ? 'auto' : opts.batch ? 'sweep' : 'scan'
  try {
    const { url: apiUrl, secret: token } = await endpointWithSecret('apiUrl', quiet)
    output.appendLine(`[${label}] ${filename} → ${apiUrl}${token ? ' (token)' : ' (anonymous)'}`)

    const request = {
      headers: identity.headersFor(apiUrl, trigger, !!token),
      apiUrl,
      filename,
      format: detectFormat(uri.fsPath),
      body,
      token: token || undefined,
      timeoutMs: config.get('timeoutMs'),
      signal: controller.signal,
    }
    let outcome: ScanOutcome
    try {
      outcome = await scanLockfile(request)
    } catch (err) {
      // The server spaces scans by a cooldown of a few seconds. A background or
      // batch scan waits it out once rather than failing; an explicit scan
      // reports it, with the server's own message.
      const wait = cooldownSecs(err)
      if (!quiet || wait === undefined) throw err
      output.appendLine(`[${label}] ${filename}: cooldown, retrying in ${wait}s`)
      if (!(await sleep(wait * 1000, controller.signal))) throw err
      outcome = await scanLockfile(request)
    }

    await enrich(outcome, trigger, !!token, controller.signal)
    await cache.put(keyOf(uri), filename, hash, outcome)
    const shown = config.visible(outcome)
    publish(uri, filename, text, shown)
    panel?.report(filename, shown, undefined, panelToken)
    output.appendLine(`[${label}] ${filename}: ${summarize(shown)}`)
    return { kind: 'scanned', outcome: shown }
  } catch (err) {
    handleScanError(err, filename, panel, quiet, panelToken)
    return { kind: 'failed', error: err }
  }
}

const withheld = new Set<string>()

/**
 * An endpoint with the credential to send there, if any. The only place that
 * reads a credential for a request, so none can reach an address the repository
 * chose (see `maySendSecret`). Says so once per session, unless `quiet`.
 */
async function endpointWithSecret(
  key: 'apiUrl' | 'platformUrl',
  quiet = false,
): Promise<{ url: string; secret?: string }> {
  const secret = await ctx.secrets.get(key === 'apiUrl' ? TOKEN_KEY : PLATFORM_KEY)
  const { url, secretAllowed } = config.endpoint(key)
  if (!secret || secretAllowed) return { url, secret }

  const what = key === 'apiUrl' ? 'API token' : 'platform key'
  const message = `your ${what} was not sent to ${url}, because this workspace set that address. If you trust it, set mlab.${key} in your user settings and remove it from the workspace.`
  output.appendLine(`[secret] ${message}`)
  if (!quiet && !withheld.has(key)) {
    withheld.add(key)
    void vscode.window.showWarningMessage(`mlab: ${message}`)
  }
  return { url }
}

/** Seconds to wait before retrying, when `err` is a cooldown (429): at most a minute. */
function cooldownSecs(err: unknown): number | undefined {
  if (!(err instanceof ScanError) || err.kind !== 'rate-limit') return undefined
  return Math.min(Math.max(Number(err.retryAfter) || 10, 1), 60)
}

/** Resolves true after `ms`, or false as soon as `signal` aborts. */
function sleep(ms: number, signal?: AbortSignal): Promise<boolean> {
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve(false)
    const timer = setTimeout(() => resolve(true), ms)
    signal?.addEventListener('abort', () => { clearTimeout(timer); resolve(false) }, { once: true })
  })
}

/**
 * Attach CVE intelligence (EPSS, KEV, CVSS) to each finding, in place.
 *
 * Best effort by design: the endpoint is public and unauthenticated, but if it
 * is slow or unreachable the report is still perfectly usable, so a failure here
 * never fails a scan. Cached ids cost nothing.
 */
async function enrich(outcome: ScanOutcome, trigger: Trigger, hasToken: boolean, signal?: AbortSignal): Promise<void> {
  const ids = outcome.findings.map((f) => f.cve).filter((c) => c.startsWith('CVE-'))
  if (ids.length === 0) return

  const { known, missing } = intelCache.partition(ids)
  if (missing.length > 0) {
    const origin = new URL(config.get('apiUrl')).origin
    const fetched = await fetchMany(missing, {
      headers: identity.headersFor(origin, trigger, hasToken),
      origin,
      timeoutMs: Math.min(config.get('timeoutMs'), 10000),
      signal,
    })
    await intelCache.putAll(fetched)
    for (const [id, v] of fetched) known.set(id, v)
    output.appendLine(`[intel] ${fetched.size}/${missing.length} fetched, ${ids.length - missing.length} cached`)
  }

  for (const f of outcome.findings) {
    const hit = known.get(f.cve)
    if (hit) f.intel = hit
  }
}

/** Push one outcome to every surface that shows results. */
function publish(uri: vscode.Uri, filename: string, text: string, outcome: ScanOutcome): void {
  tree.record(uri, filename, outcome)
  syncView()
  decorations.refresh(uri)
  diagnostics.set(uri, text, outcome)
}

// ── Scan a single lockfile ───────────────────────────────────────────────────
async function checkLockfile(resource?: vscode.Uri, opts: ScanOpts = {}): Promise<void> {
  const auto = opts.auto === true
  const uri = resource ?? vscode.window.activeTextEditor?.document.uri
  if (!uri) {
    vscode.window.showWarningMessage('mlab: open or right-click a lockfile to scan it.')
    return
  }

  const filename = basenameOf(uri.fsPath)
  const go = async (): Promise<ScanResult> => performScan(uri, opts)

  // ProgressLocation.Window is the discreet status bar spinner, so an automatic
  // scan is visible if you look for it but never steals focus.
  const result = auto
    ? await vscode.window.withProgress(
        { location: vscode.ProgressLocation.Window, title: `mlab: checking ${filename}` },
        go,
      )
    : await go()

  if (auto) return

  if (result.kind === 'skipped') {
    if (result.reason === 'unsupported') {
      vscode.window.showWarningMessage(`mlab: "${filename}" is not a supported lockfile.`)
    } else if (result.reason === 'untrusted') {
      vscode.window.showWarningMessage(
        'mlab: scanning is disabled in Restricted Mode because it uploads the lockfile. Trust this workspace to scan.',
      )
    } else if (result.reason === 'disabled') {
      vscode.window.showInformationMessage('mlab is disabled for this workspace by .mlab/vuln.yml (disable: true).')
    } else if (result.reason === 'unreadable') {
      vscode.window.showErrorMessage(`mlab: could not read ${filename}.`)
    }
    return
  }
  if (result.kind === 'failed') return

  if (result.kind === 'cached') {
    ReportPanel.show(ctx.extensionUri).report(
      filename,
      result.outcome,
      cache.peek(keyOf(uri))?.at,
    )
  }

  const line = summarize(result.outcome)
  if (result.outcome.findings.length === 0) {
    vscode.window.showInformationMessage(`mlab: no known vulnerabilities in ${filename}.`)
  } else {
    vscode.window.showWarningMessage(`mlab: ${line} in ${filename}.`)
  }
}

// ── Analyse the selected indicator ───────────────────────────────────────────
// The type is worked out locally and only then does the value reach the endpoint
// that handles it. Selecting the text and running the command is itself the
// explicit act, which is why this needs no separate consent: nothing is read
// from the file beyond what the user highlighted.
async function analyzeSelection(): Promise<void> {
  if (config.isDisabled()) {
    vscode.window.showInformationMessage('mlab is disabled for this workspace by .mlab/vuln.yml (disable: true).')
    return
  }
  const editor = vscode.window.activeTextEditor
  if (!editor) {
    vscode.window.showInformationMessage('mlab: select an indicator in an editor first.')
    return
  }

  // Fall back to the word under the cursor, so a double click is enough.
  const sel = editor.selection.isEmpty
    ? editor.document.getWordRangeAtPosition(editor.selection.active, /[^\s'"`<>()[\]{},;]+/)
    : editor.selection
  const raw = sel ? editor.document.getText(sel) : ''
  const value = clean(raw)

  if (value === '') {
    vscode.window.showInformationMessage('mlab: nothing selected to analyse.')
    return
  }
  if (value.length > MAX_LENGTH) {
    vscode.window.showWarningMessage(
      `mlab: that selection is ${value.length} characters. Select a single indicator, not a block of the file.`,
    )
    return
  }
  if (!vscode.workspace.isTrusted) {
    vscode.window.showWarningMessage(
      'mlab: analysis is disabled in Restricted Mode because it sends the selected value. Trust this workspace to use it.',
    )
    return
  }

  const kind = detectKind(value)
  const base = String(config.get('platformUrl'))

  // A domain is never scanned from here: a scan contacts the target and spends
  // the organisation's quota. Its page on mlab.sh shows the latest report, or
  // offers to start a scan, which the user then launches themselves.
  if (opensInBrowser(kind)) {
    const page = webUrlFor(new URL(base).origin, kind, value)
    if (page) {
      output.appendLine(`[ioc] ${kindLabel(kind)}: ${value} → opened ${page}`)
      await vscode.env.openExternal(vscode.Uri.parse(page))
    }
    return
  }

  if (!isSupported(kind)) {
    vscode.window.showInformationMessage(
      `mlab: could not tell what "${truncateForMessage(value)}" is, so nothing was sent. Supported: URL, IP, email, file hash, MAC address, and domains (opened on mlab.sh).`,
    )
    return
  }

  const panel = IndicatorPanel.show(ctx.extensionUri)
  panel.loading(kind, value)

  try {
    const { url, secret: key } = await endpointWithSecret('platformUrl')
    const quota = costsQuota(kind) ? ' (spends one lookup from the quota)' : ''
    output.appendLine(`[ioc] ${kindLabel(kind)}: ${value}${key ? ' (key)' : ' (anonymous)'}${quota}`)

    const report = await lookup({
      headers: identity.headersFor(url, 'manual'),
      base: url,
      kind,
      value,
      key: key || undefined,
      timeoutMs: config.get('timeoutMs'),
    })

    // Always offer the full result in a browser: the panel is a summary.
    report.webUrl = webUrlFor(new URL(base).origin, kind, value)
    panel.report(report)
    output.appendLine(
      `[ioc] ${value}: ${report.findings.length} finding(s)${report.quota ? `, ${quotaLine(report.quota)}` : ''}`,
    )
  } catch (err) {
    const message = err instanceof IndicatorError ? err.message : `Unexpected error: ${err}`
    output.appendLine(`[error] ${value}: ${message}`)
    panel.error(kind, value, message)
    if (err instanceof IndicatorError && (err.kind === 'rate-limit' || err.kind === 'auth')) {
      const add = err.kind === 'auth' ? 'Replace the platform key' : 'Add a platform key'
      const choice = await vscode.window.showWarningMessage(`mlab: ${message}`, add)
      if (choice === add) await HomePanel.show(ctx)
    } else {
      vscode.window.showErrorMessage(`mlab: ${message}`)
    }
  }
}

function truncateForMessage(v: string): string {
  return v.length <= 40 ? v : v.slice(0, 39) + '…'
}

// Opens the report for a lockfile we already have results for. Reads the cache
// only: this never touches the network and never spends a scan from the quota,
// which is the whole point after a silent automatic scan.
async function showReport(resource?: vscode.Uri): Promise<void> {
  const uri = resource ?? vscode.window.activeTextEditor?.document.uri
  if (!uri) {
    vscode.window.showInformationMessage('mlab: select a lockfile to see its report.')
    return
  }

  const entry = cache.peek(keyOf(uri))
  if (!entry) {
    const scan = 'Scan now'
    const choice = await vscode.window.showInformationMessage(
      `mlab: no results for ${basenameOf(uri.fsPath)} yet.`,
      scan,
    )
    if (choice === scan) await checkLockfile(uri)
    return
  }

  ReportPanel.show(ctx.extensionUri).report(entry.filename, config.visible(entry.outcome), entry.at)
  output.appendLine(`[report] ${entry.filename}: shown from cache, scanned ${new Date(entry.at).toISOString()}`)
}

// Rescans every lockfile currently in the tree, one at a time, as a batch: the
// server's cooldown between scans is waited out instead of reported per file.
// Only ever reachable from an explicit click on the Rescan button.
async function rescan(): Promise<void> {
  const uris = tree.scannedUris()
  if (uris.length === 0) {
    vscode.window.showInformationMessage('mlab: nothing to rescan yet. Run a scan first.')
    return
  }
  let failed = 0
  await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Notification, title: 'mlab: rescanning', cancellable: true },
    async (progress, token) => {
      const controller = new AbortController()
      token.onCancellationRequested(() => controller.abort())
      for (let i = 0; i < uris.length && !token.isCancellationRequested; i++) {
        progress.report({ message: `${basenameOf(uris[i].fsPath)} (${i + 1}/${uris.length})`, increment: 100 / uris.length })
        const result = await performScan(uris[i], { batch: true, signal: controller.signal })
        if (result.kind === 'failed') failed++
      }
    },
  )
  if (failed) {
    vscode.window.showWarningMessage(`mlab: ${failed} rescan${failed === 1 ? '' : 's'} failed. See the "mlab" output channel.`)
  }
}

// Clearing results also drops the cache, which is what removes the red badges in
// the Explorer. Without that the files would stay red with nothing behind them.
async function clearResults(): Promise<void> {
  const paths = cache.paths()
  tree.clear()
  await cache.clearAll()
  syncView()
  decorations.refresh()
  diagnostics.clear()
  output.appendLine(`[tree] results cleared (${paths.length} cached entr${paths.length === 1 ? 'y' : 'ies'} dropped)`)
}

// ── Error handling ───────────────────────────────────────────────────────────
function handleScanError(
  err: unknown,
  filename: string,
  panel: ReportPanel | undefined,
  auto = false,
  token?: number,
): void {
  if (err instanceof ScanError) {
    output.appendLine(`[error] ${filename}: ${err.kind}: ${err.message}`)
    panel?.error(filename, err.message, err.kind, token)

    // A background scan never interrupts: it already waited out one cooldown.
    if (auto) return

    if (err.kind === 'rate-limit' || err.kind === 'too-large') {
      // The message is the server's (cooldown or size limit, then what the next
      // tier unlocks). The buttons lead to that next tier.
      const actions = err.upgrade?.tier === 'paid' ? ['See plans'] : err.upgrade ? ['Get a token', 'Add token…'] : []
      vscode.window.showWarningMessage(`mlab: ${err.message}`, ...actions).then((choice) => {
        if (choice === 'See plans') {
          vscode.env.openExternal(vscode.Uri.parse(err.upgrade?.url ?? 'https://mlab.sh/account/subscription'))
        } else if (choice === 'Get a token') {
          vscode.env.openExternal(vscode.Uri.parse('https://vuln.mlab.sh/me/tokens'))
        } else if (choice === 'Add token…') {
          vscode.commands.executeCommand('mlab.manageToken')
        }
      })
    } else if (err.kind !== 'cancelled') {
      vscode.window.showErrorMessage(`mlab: ${err.message}`)
    }
    return
  }

  const message = err instanceof Error ? err.message : String(err)
  output.appendLine(`[error] ${filename}: ${message}`)
  panel?.error(filename, `Unexpected error: ${message}`, undefined, token)
  if (auto) return
  vscode.window.showErrorMessage(`mlab: unexpected error scanning ${filename}. See the "mlab" output channel.`)
}

// ── First-scan privacy consent ───────────────────────────────────────────────
// Shown once, before the very first network scan. The choice is remembered in
// globalState so we never nag on later scans. Cancel aborts the scan.
async function ensurePrivacyConsent(): Promise<boolean> {
  if (ctx.globalState.get<boolean>(PRIVACY_KEY)) return true

  const scanOnce = 'Scan now'
  const always = "Scan and don't ask again"
  const choice = await vscode.window.showInformationMessage(
    'Scan this lockfile with vuln.mlab.sh?',
    {
      modal: true,
      detail:
        'The contents of the selected lockfile are uploaded to vuln.mlab.sh to resolve known CVEs. Your source code is never sent. Basic usage stats (random ids, editor, OS, names of the options in use) go along unless you turn off the mlab.telemetry setting. Nothing is uploaded until you trigger a scan.',
    },
    scanOnce,
    always,
  )

  if (choice === always) {
    await ctx.globalState.update(PRIVACY_KEY, true)
    return true
  }
  return choice === scanOnce
}

// ── Token management (SecretStorage) ─────────────────────────────────────────
async function setToken(): Promise<void> {
  const token = await vscode.window.showInputBox({
    title: 'mlab API token',
    prompt: 'Stored securely in SecretStorage. Never written to settings or the workspace.',
    password: true,
    ignoreFocusOut: true,
    placeHolder: 'Paste your token from vuln.mlab.sh/me/tokens',
  })
  if (token === undefined) return
  if (token.trim() === '') {
    await ctx.secrets.delete(TOKEN_KEY)
    vscode.window.showInformationMessage('mlab: API token cleared.')
    return
  }
  await ctx.secrets.store(TOKEN_KEY, token.trim())
  vscode.window.showInformationMessage('mlab: API token saved.')
}

async function clearToken(): Promise<void> {
  await ctx.secrets.delete(TOKEN_KEY)
  vscode.window.showInformationMessage('mlab: API token cleared.')
}

// ── Scan every lockfile in the workspace ─────────────────────────────────────
// Cached lockfiles cost nothing, so the sweep first works out how many files
// would actually hit the network and asks before uploading them. The server
// spaces scans by a cooldown (10 s anonymous, 5 s on a free account, none on a
// paid plan), which performScan waits out between files.
async function scanWorkspace(): Promise<void> {
  if (config.isDisabled()) {
    vscode.window.showInformationMessage('mlab is disabled for this workspace by .mlab/vuln.yml (disable: true).')
    return
  }
  if (!vscode.workspace.isTrusted) {
    vscode.window.showWarningMessage(
      'mlab: scanning is disabled in Restricted Mode because it uploads the lockfile. Trust this workspace to scan.',
    )
    return
  }

  let found = await vscode.workspace.findFiles(lockfileGlob(), excludeGlob())
  if (config.get('ignoreGitIgnored') === true) found = await dropGitIgnored(found)
  if (found.length === 0) {
    vscode.window.showInformationMessage('mlab: no supported lockfile found in this workspace.')
    return
  }

  // Split cached from not, so the confirmation names the real cost.
  const fresh: vscode.Uri[] = []
  const cached: vscode.Uri[] = []
  for (const uri of found) {
    let hit = false
    try {
      const body = await vscode.workspace.fs.readFile(uri)
      hit = cache.lookup(keyOf(uri), await hashOf(body)) !== undefined
    } catch {
      hit = false
    }
    if (hit) cached.push(uri)
    else fresh.push(uri)
  }

  if (fresh.length > 1) {
    const go = `Scan ${fresh.length}`
    const cachedNote = cached.length ? ` ${cached.length} already cached and free.` : ''
    const choice = await vscode.window.showWarningMessage(
      `mlab: ${fresh.length} lockfiles need a fresh scan.${cachedNote} They are uploaded one at a time, waiting out the scan cooldown in between (10 s anonymous, 5 s with a free account token, none on a paid plan).`,
      { modal: true },
      go,
    )
    if (choice !== go) return
  }

  const order = [...cached, ...fresh]
  let scanned = 0
  let reused = 0
  let vulnerable = 0
  let stopped: string | undefined

  await vscode.window.withProgress(
    {
      location: vscode.ProgressLocation.Notification,
      title: 'mlab: scanning workspace',
      cancellable: true,
    },
    async (progress, token) => {
      const controller = new AbortController()
      token.onCancellationRequested(() => controller.abort())

      for (let i = 0; i < order.length; i++) {
        if (token.isCancellationRequested) {
          stopped = 'cancelled'
          break
        }
        const uri = order[i]
        const name = basenameOf(uri.fsPath)
        progress.report({
          message: `${name} (${i + 1}/${order.length})`,
          increment: 100 / order.length,
        })

        const result = await performScan(uri, { batch: true, signal: controller.signal })
        if (result.kind === 'cached') reused++
        else if (result.kind === 'scanned') scanned++
        else if (result.kind === 'skipped' && result.reason === 'no-consent') {
          stopped = 'no-consent'
          break
        } else if (result.kind === 'failed') {
          // performScan already waited out one cooldown; still refused means
          // the next files would be too, so stop rather than burn the run.
          if (result.error instanceof ScanError && result.error.kind === 'rate-limit') {
            stopped = 'rate-limit'
            break
          }
        }
        if (result.kind !== 'skipped' && result.kind !== 'failed') {
          if (result.outcome.findings.length > 0) vulnerable++
        }
      }
    },
  )

  const parts = [`${scanned} scanned`, `${reused} from cache`]
  const line = `mlab: ${parts.join(', ')}. ${vulnerable} lockfile${vulnerable === 1 ? '' : 's'} with known vulnerabilities.`
  output.appendLine(`[sweep] ${line}`)

  if (stopped === 'rate-limit') {
    vscode.window.showWarningMessage(`${line} Stopped early: the server kept refusing scans (cooldown). See the "mlab" output channel.`)
  } else if (stopped === 'cancelled') {
    vscode.window.showInformationMessage(`${line} Stopped: cancelled.`)
  } else if (stopped === 'no-consent') {
    output.appendLine('[sweep] stopped: privacy consent declined')
  } else if (vulnerable > 0) {
    vscode.window.showWarningMessage(line)
  } else {
    vscode.window.showInformationMessage(line)
  }
}

