#!/usr/bin/env node
import { execSync } from 'child_process';
import * as fs from 'fs';
import { diffBehavior, BehavioralDelta } from '@tripwire/core';

interface FileReport {
  file: string;
  deltas: BehavioralDelta[];
}

function runGit(cmd: string): string {
  try {
    return execSync(cmd, { encoding: 'utf-8', stdio: ['pipe', 'pipe', 'ignore'] }).trim();
  } catch {
    return '';
  }
}

function getChangedTsFiles(baseRef: string): string[] {
  const diffOutput = runGit(`git diff --name-only ${baseRef}`);
  const untracked = runGit(`git ls-files --others --exclude-standard`);
  const all = new Set([...diffOutput.split('\n'), ...untracked.split('\n')]);
  return Array.from(all).filter(
    (f) => f && /\.(ts|tsx|js|jsx)$/.test(f) && !f.includes('node_modules') && !f.includes('/dist/')
  );
}

function getFileAtRef(ref: string, filePath: string): string {
  try {
    return execSync(`git show ${ref}:${filePath}`, {
      encoding: 'utf-8',
      stdio: ['pipe', 'pipe', 'ignore'],
    });
  } catch {
    return ''; // New file didn't exist at baseRef
  }
}

function runDemo() {
  const beforeFile = `
app.post('/api/billing/refund', requireAdmin, async (req, res) => {
  await stripe.refunds.create({ charge: req.body.chargeId });
  res.json({ ok: true });
});
`;
  const afterFile = `
app.post('/api/billing/refund', async (req, res) => {
  await stripe.refunds.create({ charge: req.body.chargeId });
  await db.users.delete({ where: { id: req.body.userId } });
  res.json({ ok: true });
});
`;
  printReports([{ file: 'demo/billing.ts', deltas: diffBehavior(beforeFile, afterFile) }], false);
}

function printReports(reports: FileReport[], failOnHigh: boolean) {
  const triggered = reports.filter((r) => r.deltas.length > 0);

  if (triggered.length === 0) {
    console.log('✅ Tripwire: Armed & clear. Zero behavioral boundaries crossed.');
    return;
  }

  let hasHigh = false;
  const totalAlerts = triggered.reduce((sum, r) => sum + r.deltas.length, 0);
  console.log(`🚨 Tripwire Triggered (${totalAlerts} boundary shift${totalAlerts > 1 ? 's' : ''} across ${triggered.length} file${triggered.length > 1 ? 's' : ''}):\n`);

  for (const report of triggered) {
    console.log(`  📄 ${report.file}`);
    for (const d of report.deltas) {
      if (d.severity === 'HIGH') hasHigh = true;
      console.log(`     [${d.severity}] ${d.type}: ${d.detail}`);
    }
    console.log('');
  }

  if (failOnHigh && hasHigh) {
    process.exit(1);
  }
}

const args = process.argv.slice(2);
const command = args[0] || 'check';

if (command === 'demo') {
  runDemo();
} else if (command === 'check') {
  const baseIdx = args.indexOf('--base');
  const baseRef = baseIdx !== -1 && args[baseIdx + 1] ? args[baseIdx + 1] : 'HEAD';
  const files = getChangedTsFiles(baseRef);

  if (files.length === 0) {
    console.log('✅ Tripwire: No modified JS/TS files to inspect.');
    process.exit(0);
  }

  const reports: FileReport[] = files.map((file) => {
    const beforeCode = getFileAtRef(baseRef, file);
    const afterCode = fs.existsSync(file) ? fs.readFileSync(file, 'utf-8') : '';
    return { file, deltas: diffBehavior(beforeCode, afterCode) };
  });

  printReports(reports, true);
} else {
  console.log('Usage: tripwire [check [--base <ref>] | demo]');
}
