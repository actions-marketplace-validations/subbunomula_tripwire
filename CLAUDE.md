# Tripwire — Project Context & Agent Instructions

Tripwire (`subbunomula/tripwire`) is a deterministic, zero-noise polyglot behavioral diff and security guardrail for AI-assisted codebases across VS Code, Cursor, Claude Code, Windsurf, and GitHub Pull Requests.

## Current Architecture (`v0.3`)
- **`packages/core` (`@tripwire/core`):** Hybrid AST engine using TypeScript compiler API (`ts.createSourceFile`) for `.ts/.tsx/.js/.jsx` and `web-tree-sitter` + `tree-sitter-wasms` for `.java` (Spring/JAX-RS), `.cs` (ASP.NET Core), `.go` (Gin/Echo/Chi/net/http), `.rs` (Actix/Axum), and `.py` (FastAPI/Django/Flask). Supports `.tripwire.yml` custom rules and `router.use(...)` middleware inheritance.
- **`packages/cli` (`@tripwire/cli`):** Real git diff scanner (`tripwire check [--base <ref>]`), config generator (`tripwire init`), and 6-language showcase (`tripwire demo`).
- **`packages/mcp-server` (`@tripwire/mcp-server`):** Model Context Protocol `stdio` server exposing `verify_behavioral_diff`.
- **`packages/vscode-ext` (`tripwire-vscode`):** Offline-capable `.vsix` extension with bundled `.wasm` grammars, on-save `git HEAD` diffing, inline diagnostics, and live status bar badge.
- **`.github/workflows/tripwire.yml`:** Self-hosting PR check running `npm test` and `tripwire check`.

## Next Milestones (`v0.4+`)
1. Publish `@tripwire/core`, `@tripwire/cli`, and `@tripwire/mcp-server` to npm so developers can run `npx @tripwire/cli check` without cloning.
2. Add optional `--explain` LLM risk summary mode over AST deltas and a reusable GitHub Action (`uses: subbunomula/tripwire@v1`).
3. Expand framework coverage (Axum `Router::route` chains in Rust, Gin `r.Group(...)` middleware groups in Go, and Spring `SecurityFilterChain` rules in Java).
