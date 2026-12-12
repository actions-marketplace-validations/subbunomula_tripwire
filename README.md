# Tripwire

**Invisible on clean diffs. Loud when behavior breaks.**

Tripwire is a deterministic, zero-noise behavioral diff and security guardrail for AI-assisted codebases across VS Code, Cursor, Claude Code, and GitHub Pull Requests.

## Quickstart
```bash
npm install && npm run build && npm test && npm run test:demo
```

## CLI Usage
```bash
node packages/cli/dist/index.js check              # Scan working tree against HEAD
node packages/cli/dist/index.js check --base main  # Scan branch diff against main
node packages/cli/dist/index.js init               # Generate .tripwire.yml
```

## MCP Server (Claude Code / Cursor / Windsurf)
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

## VS Code / Cursor Extension
```bash
npm run package --workspace=tripwire-vscode
```
Install the generated `.vsix` via **Extensions: Install from VSIX...**.
