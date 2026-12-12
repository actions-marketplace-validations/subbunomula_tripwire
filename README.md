# ⚡ Tripwire

**Invisible on clean diffs. Loud when behavior breaks.**

Tripwire is a deterministic, zero-noise behavioral diff and security guardrail for AI-assisted codebases across **VS Code, Cursor, Claude Code, Windsurf, and GitHub Pull Requests**.

Unlike chatty AI code reviewers that leave style nitpicks on every PR, Tripwire parses Abstract Syntax Trees (ASTs) before and after a change—staying completely silent on safe refactors and alerting only when access control, route exposure, or destructive side-effects shift.

---

## Why Tripwire?

When an AI coding agent refactors an 800-line file and accidentally drops an admin check, Tripwire catches the exact behavioral shift:

```ts
// Before (main)
app.post('/api/billing/refund', requireAdmin, async (req, res) => {
  await stripe.refunds.create({ charge: req.body.chargeId });
});

// After (PR) — requireAdmin removed & destructive sink added
app.post('/api/billing/refund', async (req, res) => {
  await stripe.refunds.create({ charge: req.body.chargeId });
  await db.users.delete({ where: { id: req.body.userId } });
});
```

```text
🚨 Tripwire Triggered (2 boundary shifts across 1 file):

  📄 src/routes/billing.ts
     [Line 2] [HIGH] AUTH_GUARD_REMOVED: Auth guard 'requireAdmin' was removed from 'POST /api/billing/refund'
     [Line 4] [MEDIUM] NEW_SENSITIVE_SINK: Sensitive operation 'db.users.delete' added inside 'POST /api/billing/refund'
```

## Language & Framework Support

| Ecosystem | Status | Supported Frameworks & Signals |
| :--- | :--- | :--- |
| **TypeScript / JavaScript** | ✅ Available (`v0.2`) | Express, Fastify, Hono, Next.js App Router, NestJS (`@UseGuards`), tRPC (`protectedProcedure`) |
| **Java** | 🚧 Planned (`v0.3`) | Spring Boot (`@PreAuthorize`, `@Secured`, `@PostMapping`), JAX-RS (`@RolesAllowed`) |
| **.NET (C#)** | 🚧 Planned (`v0.3`) | ASP.NET Core (`[Authorize]`, `RequireAuthorization`), Entity Framework `ExecuteDelete` |
| **Go** | 🚧 Planned (`v0.3`) | Gin, Echo, Chi, `net/http` middleware, `database/sql`, `os/exec` |
| **Rust** | 🚧 Planned (`v0.3`) | Axum, Actix-web extractors/guards, `sqlx`, `std::process::Command` |
| **Python** | 🚧 Planned (`v0.3`) | FastAPI (`Depends`), Django (`@login_required`), Flask, `subprocess` / `eval` |

### What Tripwire Catches
* **`AUTH_GUARD_REMOVED` (`HIGH`):** Auth middleware, session checks, extractors, or decorators removed from an existing endpoint.
* **`NEW_ROUTE_EXPOSED` (`HIGH`):** New route added without any recognized auth guard.
* **`NEW_SENSITIVE_SINK` (`MEDIUM`):** Destructive DB mutations, payment actions, raw SQL execution, or shell/file execution calls introduced.

---

## Quickstart

```bash
git clone [https://github.com/subbunomula/tripwire.git](https://github.com/subbunomula/tripwire.git)
cd tripwire
npm install && npm run build && npm test && npm run test:demo
```

## CLI Usage

```bash
node packages/cli/dist/index.js check              # Scan working tree against HEAD
node packages/cli/dist/index.js check --base main  # Scan branch diff against main
node packages/cli/dist/index.js init               # Generate .tripwire.yml
node packages/cli/dist/index.js demo               # Run built-in multi-framework demo
```

## MCP Server (Claude Code / Cursor / Windsurf)

Register Tripwire in `.cursor/mcp.json` or your Claude Code MCP config so coding agents verify their own edits before finishing:

```json
{
  "mcpServers": {
    "tripwire": {
      "command": "node",
      "args": ["/ABSOLUTE/PATH/TO/tripwire/packages/mcp-server/dist/index.js"]
    }
  }
}
```

## VS Code / Cursor / Windsurf Extension

Package the extension into a `.vsix` file:

```bash
npm run package --workspace=tripwire-vscode
```

Open the Command Palette → **Extensions: Install from VSIX...** → select `packages/vscode-ext/tripwire-vscode-0.2.0.vsix`. Tripwire scans active files against `git HEAD` on every save (`Ctrl+S` / `Cmd+S`), underlines risky lines inline, and updates the status bar (`🛡️ Tripwire: Armed`).

## GitHub Actions PR Gate

Tripwire includes a self-hosting workflow at `.github/workflows/tripwire.yml` that runs `tripwire check --base origin/main` on every Pull Request, stays silent on clean diffs, and posts a single summary alert if a behavioral boundary shifts.

## Configuration (`.tripwire.yml`)

Tripwire works with zero configuration out of the box. Run `tripwire init` to customize auth guards, sensitive sinks, or ignored paths:

```yaml
customAuthGuards:
  - withTenantScope
  - verifyOrgRole

customSinks:
  - billing.voidInvoice
  - storage.deleteBucket

ignorePaths:
  - tests/
  - __tests__/
```

## Monorepo Architecture

* `packages/core` (`@tripwire/core`) — Zero-native-dependency AST behavioral diff engine.
* `packages/cli` (`@tripwire/cli`) — Git diff scanner and CI exit-code gate.
* `packages/mcp-server` (`@tripwire/mcp-server`) — Model Context Protocol `stdio` server (`verify_behavioral_diff`).
* `packages/vscode-ext` (`tripwire-vscode`) — Inline editor diagnostics and status bar integration.

## License

MIT
