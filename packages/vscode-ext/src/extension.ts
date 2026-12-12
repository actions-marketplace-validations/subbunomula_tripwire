import * as vscode from 'vscode';
import { execFileSync } from 'child_process';
import * as path from 'path';
import { diffBehavior, BehavioralDelta } from '@tripwire/core';

const SUPPORTED_LANGS = new Set([
  'typescript',
  'typescriptreact',
  'javascript',
  'javascriptreact',
]);

let diagnosticCollection: vscode.DiagnosticCollection;
let statusBarItem: vscode.StatusBarItem;

function getHeadVersion(filePath: string): string | null {
  const workspaceFolder = vscode.workspace.getWorkspaceFolder(vscode.Uri.file(filePath));
  if (!workspaceFolder) return null;

  const cwd = workspaceFolder.uri.fsPath;
  const relPath = path.relative(cwd, filePath).split(path.sep).join('/');

  try {
    return execFileSync('git', ['show', `HEAD:${relPath}`], {
      cwd,
      encoding: 'utf-8',
      stdio: ['pipe', 'pipe', 'ignore'],
    });
  } catch {
    // Either new untracked file or not a git repo
    return '';
  }
}

function updateStatusBar(totalShifts: number) {
  if (totalShifts === 0) {
    statusBarItem.text = '$(shield) Tripwire: Armed';
    statusBarItem.tooltip = 'Tripwire active — zero behavioral boundaries crossed';
    statusBarItem.backgroundColor = undefined;
  } else {
    statusBarItem.text = `$(alert) Tripwire: ${totalShifts} Shift${totalShifts > 1 ? 's' : ''}`;
    statusBarItem.tooltip = 'Tripwire detected behavioral boundary shifts! Click to re-scan.';
    statusBarItem.backgroundColor = new vscode.ThemeColor('statusBarItem.errorBackground');
  }
}

function scanDocument(doc: vscode.TextDocument) {
  if (doc.uri.scheme !== 'file' || !SUPPORTED_LANGS.has(doc.languageId)) {
    return;
  }

  const beforeCode = getHeadVersion(doc.uri.fsPath);
  if (beforeCode === null) {
    diagnosticCollection.delete(doc.uri);
    updateStatusBar(0);
    return;
  }

  const afterCode = doc.getText();
  const deltas: BehavioralDelta[] = diffBehavior(beforeCode, afterCode);

  const diagnostics: vscode.Diagnostic[] = deltas.map((delta) => {
    const lineIdx = Math.max(0, Math.min(delta.line - 1, doc.lineCount - 1));
    const lineRange = doc.lineAt(lineIdx).range;

    const severity =
      delta.severity === 'HIGH'
        ? vscode.DiagnosticSeverity.Error
        : vscode.DiagnosticSeverity.Warning;

    const diag = new vscode.Diagnostic(
      lineRange,
      `[Tripwire ${delta.severity}] ${delta.detail}`,
      severity
    );
    diag.source = 'Tripwire';
    diag.code = delta.type;
    return diag;
  });

  diagnosticCollection.set(doc.uri, diagnostics);
  updateStatusBar(deltas.length);
}

export function activate(context: vscode.ExtensionContext) {
  diagnosticCollection = vscode.languages.createDiagnosticCollection('tripwire');
  context.subscriptions.push(diagnosticCollection);

  statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBarItem.command = 'tripwire.checkActiveFile';
  updateStatusBar(0);
  statusBarItem.show();
  context.subscriptions.push(statusBarItem);

  // Scan on every file save (Ctrl+S / Cmd+S)
  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument((doc) => {
      scanDocument(doc);
    })
  );

  // Update status bar when switching tabs
  context.subscriptions.push(
    vscode.window.onDidChangeActiveTextEditor((editor) => {
      if (editor) {
        scanDocument(editor.document);
      } else {
        updateStatusBar(0);
      }
    })
  );

  // Register manual scan command
  context.subscriptions.push(
    vscode.commands.registerCommand('tripwire.checkActiveFile', () => {
      const editor = vscode.window.activeTextEditor;
      if (editor) {
        scanDocument(editor.document);
        vscode.window.showInformationMessage('Tripwire: Active file scanned against HEAD.');
      }
    })
  );

  // Scan currently open file on activation
  if (vscode.window.activeTextEditor) {
    scanDocument(vscode.window.activeTextEditor.document);
  }
}

export function deactivate() {
  diagnosticCollection?.dispose();
  statusBarItem?.dispose();
}
