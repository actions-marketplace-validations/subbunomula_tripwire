# ⚡ Tripwire

**Invisible on clean diffs. Loud when behavior breaks.**

Tripwire is a deterministic, zero-noise behavioral diff and security guardrail for AI-assisted codebases across **VS Code, Cursor, Claude Code, Windsurf, and GitHub Pull Requests**.

Unlike chatty AI code reviewers that leave style nitpicks on every PR, Tripwire parses Abstract Syntax Trees (ASTs) before and after a change—staying silent on safe refactors and alerting only when access control, route exposure, or destructive side-effects shift.

---

## Why Tripwire?

When an AI coding agent refactors a file and accidentally drops an admin check, Tripwire catches the exact behavioral shift:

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

## Polyglot Language & Framework Support (`v0.4`)

Tripwire uses TypeScript's native compiler AST for JS/TS and WebAssembly Tree-sitter grammars (`web-tree-sitter`) for Java, C#, Go, Rust, and Python—requiring no C++ compilation or native bindings.

| Ecosystem | Extensions | Supported Frameworks & Signals |
| :--- | :--- | :--- |
| **TypeScript / JavaScript** | `.ts`, `.tsx`, `.js`, `.jsx` | Express, Fastify, Hono (`router.use`), Next.js App Router, NestJS (`@UseGuards`), tRPC (`protectedProcedure`) |
| **Java** | `.java` | Spring Boot (`@PreAuthorize`, `@Secured`, `@PostMapping`), JAX-RS (`@RolesAllowed`), `deleteById` / `executeUpdate` |
| **.NET (C#)** | `.cs` | ASP.NET Core (`[Authorize]`, `RequireAuthorization`, Minimal APIs), Entity Framework `ExecuteDelete` |
| **Go** | `.go` | Gin, Echo, Chi, `net/http` middleware (`RequireAuth`, `JWTMiddleware`), `db.Exec`, `exec.Command` |
| **Rust** | `.rs` | Actix-web (`#[get]`, `#[post]`), extractors/guards (`AuthUser`, `RequireAdmin`), `sqlx`, `Command::new` |
| **Python** | `.py` | FastAPI (`Depends`), Django (`@login_required`), Flask, `subprocess` / `eval` |

### What Tripwire Catches
* **`AUTH_GUARD_REMOVED` (`HIGH`):** Auth middleware, session checks, extractors, or decorators removed from an existing endpoint.
* **`NEW_ROUTE_EXPOSED` (`HIGH`):** New route added without any recognized auth guard.
* **`NEW_SENSITIVE_SINK` (`MEDIUM`):** Destructive DB mutations, payment actions, raw SQL execution, or shell/file execution calls introduced.

---

## Add to Any GitHub Repo in 3 Lines (GitHub Action)

Drop this workflow into `.github/workflows/tripwire.yml` in any repository—no cloning or setup required:

```yaml
name: Tripwire Guardrail
on:
  pull_request:
    branches: [main]

permissions:
  contents: read
  pull-requests: write

jobs:
  tripwire:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: subbunomula/tripwire@v0.4.2
```

## CLI Usage (`npx` or Local)

```bash
npx @subbunomula/tripwire-cli check              # Scan working tree against HEAD
npx @subbunomula/tripwire-cli check --base main  # Scan branch diff against main
npx @subbunomula/tripwire-cli init               # Generate .tripwire.yml
npx @subbunomula/tripwire-cli demo               # Run 6-language polyglot demo
```

## MCP Server (Claude Code / Cursor / Windsurf)

Register Tripwire in `.cursor/mcp.json` or your Claude Code MCP config so coding agents verify their own edits before finishing:

```json
{
  "mcpServers": {
    "tripwire": {
      "command": "npx",
      "args": ["-y", "@subbunomula/tripwire-mcp-server"]
    }
  }
}
```

## VS Code / Cursor / Windsurf Extension

Download `tripwire-vscode-0.4.2.vsix` from the [GitHub Releases](https://github.com/subbunomula/tripwire/releases) page (or build locally with `npm run package --workspace=tripwire-vscode`), then open the Command Palette → **Extensions: Install from VSIX...**.

Tripwire scans active files against `git HEAD` on every save (`Ctrl+S` / `Cmd+S`), underlines risky lines inline, and updates the status bar (`🛡️ Tripwire: Armed`).

## Configuration (`.tripwire.yml`)

Run `tripwire init` to generate a starter `.tripwire.yml` for custom auth guards, sensitive sinks, or ignored paths:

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

* `packages/core` (`@subbunomula/tripwire-core`) — Polyglot TypeScript + WASM Tree-sitter AST behavioral diff engine.
* `packages/cli` (`@subbunomula/tripwire-cli`) — Git diff scanner and CI exit-code gate.
* `packages/tripwire` (`@subbunomula/tripwire`) — Zero-config `npx @subbunomula/tripwire-cli` CLI entry point.
* `packages/mcp-server` (`@subbunomula/tripwire-mcp-server`) — Model Context Protocol `stdio` server (`verify_behavioral_diff`).
* `packages/vscode-ext` (`tripwire-vscode`) — Inline editor diagnostics and status bar integration.

## License

MIT
