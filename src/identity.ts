import * as vscode from 'vscode'
import { clientHeaders, optionsOn, statsEnabled, Trigger } from './api/identity'
import * as config from './config'
import { osName, telemetryEnv } from './platform'

// Feeds ./api/identity with what only the editor knows. Everything is read per
// request, so turning usage stats off applies to the very next one.

let ctx: vscode.ExtensionContext

export function init(context: vscode.ExtensionContext): void {
  ctx = context
}

export function headersFor(url: string, trigger: Trigger, hasToken = false): Record<string, string> {
  return clientHeaders(url, trigger, {
    version: ctx.extension.packageJSON.version,
    stats: statsEnabled(vscode.env.isTelemetryEnabled, config.get('telemetry'), telemetryEnv()),
    installStore: ctx.globalState,
    projectStore: vscode.workspace.workspaceFolders?.length ? ctx.workspaceState : undefined,
    appName: vscode.env.appName,
    appVersion: vscode.version,
    os: osName(),
    opts: optionsOn(config.get, hasToken),
  })
}
