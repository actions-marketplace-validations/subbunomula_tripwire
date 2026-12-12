#!/usr/bin/env node
import { execSync } from 'child_process';
import * as fs from 'fs';
import { diffBehavior, loadTripwireConfig, isIgnoredFilePath, BehavioralDelta } from '@subbunomula/tripwire-core';

interface FileReport {
  file: string;
  deltas: BehavioralDelta[];
}

const SUPPORTED_EXT_REGEX = /\.(ts|tsx|js|jsx|java|cs|go|rs|py)$/;

function runGit(cmd: string): string {
  try {
    return execSync(cmd, { encoding: 'utf-8', stdio: ['pipe', 'pipe', 'ignore'] }).trim();
  } catch {
    return '';
  }
}

function getChangedSourceFiles(baseRef: string, ignorePaths: string[], includeTests: boolean): string[] {
  const diffOutput = runGit(`git diff --name-only ${baseRef}`);
  const untracked = runGit(`git ls-files --others --exclude-standard`);
  const all = new Set([...diffOutput.split('\n'), ...untracked.split('\n')]);
  return Array.from(all).filter((f) => {
    if (!f || !SUPPORTED_EXT_REGEX.test(f)) return false;
    if (isIgnoredFilePath(f, ignorePaths, includeTests)) return false;
    return true;
  });
}

function getFileAtRef(ref: string, filePath: string): string {
  try {
    return execSync(`git show ${ref}:${filePath}`, {
      encoding: 'utf-8',
      stdio: ['pipe', 'pipe', 'ignore'],
    });
  } catch {
    return '';
  }
}

function initConfig() {
  if (fs.existsSync('.tripwire.yml')) {
    console.log('⚠️  .tripwire.yml already exists in this directory.');
    return;
  }
  const template = `# Tripwire Behavioral Guardrail Configuration
customAuthGuards:
  - withTenantScope
  - verifyOrgRole

customSinks:
  - billing.voidInvoice
  - storage.deleteBucket

ignorePaths:
  - tests/
  - __tests__/
`;
  fs.writeFileSync('.tripwire.yml', template, 'utf-8');
  console.log('✅ Created .tripwire.yml with default custom rule templates.');
}

async function runDemo() {
  const samples = [
    {
      file: 'src/routes/billing.ts',
      before: `app.post('/api/billing/refund', requireAdmin, async (req, res) => { await stripe.refunds.create(); });`,
      after: `app.post('/api/billing/refund', async (req, res) => { await stripe.refunds.create(); await db.users.delete(); });`,
    },
    {
      file: 'src/main/java/com/acme/BillingController.java',
      before: `public class BillingController { @PreAuthorize("hasRole('ADMIN')") @PostMapping("/refund") public void refund() {} }`,
      after: `public class BillingController { @PostMapping("/refund") public void refund() { userRepo.deleteById(1L); } }`,
    },
    {
      file: 'Controllers/BillingController.cs',
      before: `public class BillingController { [Authorize] [HttpPost("refund")] public void Refund() {} }`,
      after: `public class BillingController { [HttpPost("refund")] public void Refund() { db.Users.ExecuteDelete(); } }`,
    },
    {
      file: 'handlers/billing.go',
      before: `func Register(r *gin.Engine) { r.POST("/refund", RequireAdmin, refundHandler) }`,
      after: `func Register(r *gin.Engine) { r.POST("/refund", refundHandler) }`,
    },
    {
      file: 'src/routes/billing.rs',
      before: `#[post("/refund")] async fn refund(admin: RequireAdmin) {}`,
      after: `#[post("/refund")] async fn refund() {}`,
    },
    {
      file: 'app/routes/billing.py',
      before: `@router.post("/refund")\nasync def refund(user = Depends(require_admin)):\n    pass`,
      after: `@router.post("/refund")\nasync def refund():\n    await db.delete()`,
    },
  ];

  const reports: FileReport[] = [];
  for (const s of samples) {
    reports.push({
      file: s.file,
      deltas: await diffBehavior(s.before, s.after, s.file),
    });
  }

  printReports(reports, false);
}

function printReports(reports: FileReport[], failOnHigh: boolean) {
  const triggered = reports.filter((r) => r.deltas.length > 0);

  if (triggered.length === 0) {
    console.log('✅ Tripwire: Armed & clear. Zero behavioral boundaries crossed.');
    return;
  }

  let hasHigh = false;
  const totalAlerts = triggered.reduce((sum, r) => sum + r.deltas.length, 0);
  console.log(
    `🚨 Tripwire Triggered (${totalAlerts} boundary shift${totalAlerts > 1 ? 's' : ''} across ${triggered.length} file${triggered.length > 1 ? 's' : ''}):\n`
  );

  for (const report of triggered) {
    console.log(`  📄 ${report.file}`);
    for (const d of report.deltas) {
      if (d.severity === 'HIGH') hasHigh = true;
      console.log(`     [Line ${d.line}] [${d.severity}] ${d.type}: ${d.detail}`);
    }
    console.log('');
  }

  if (failOnHigh && hasHigh) {
    process.exit(1);
  }
}

async function main() {
  const args = process.argv.slice(2);
  const command = args[0] || 'check';

  if (command === 'init') {
    initConfig();
  } else if (command === 'demo') {
    await runDemo();
  } else if (command === 'check') {
    const config = loadTripwireConfig();
    const includeTests = args.includes('--include-tests') || Boolean(config.includeTests);
    config.includeTests = includeTests;
    const baseIdx = args.indexOf('--base');
    const baseRef = baseIdx !== -1 && args[baseIdx + 1] ? args[baseIdx + 1] : 'HEAD';
    const files = getChangedSourceFiles(baseRef, config.ignorePaths, includeTests);

    if (files.length === 0) {
      console.log('✅ Tripwire: No modified source files to inspect.');
      process.exit(0);
    }

    const reports: FileReport[] = [];
    for (const file of files) {
      const beforeCode = getFileAtRef(baseRef, file);
      const afterCode = fs.existsSync(file) ? fs.readFileSync(file, 'utf-8') : '';
      reports.push({ file, deltas: await diffBehavior(beforeCode, afterCode, file, config) });
    }

    printReports(reports, true);
  } else {
    console.log('Usage: tripwire [check [--base <ref>] [--include-tests] | init | demo]');
  }
}

main().catch((err) => {
  console.error('Tripwire CLI error:', err);
  process.exit(1);
});
