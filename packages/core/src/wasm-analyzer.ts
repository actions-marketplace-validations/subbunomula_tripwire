import * as path from "path";
import * as fs from "fs";

// eslint-disable-next-line @typescript-eslint/no-var-requires
const Parser = require("web-tree-sitter");

export interface WasmSignal {
  name: string;
  line: number;
  column: number;
}

export interface WasmRouteProfile {
  route: string;
  framework: string;
  line: number;
  authGuards: WasmSignal[];
  sensitiveSinks: WasmSignal[];
}

export interface WasmBehaviorProfile {
  routes: WasmRouteProfile[];
  fileAuthGuards: WasmSignal[];
  fileSensitiveSinks: WasmSignal[];
}

interface LanguageSpec {
  id: string;
  wasmFile: string;
  defaultAuth: string[];
  defaultSinks: string[];
  routeNodeTypes: Set<string>;
  extractRoute: (node: any) => string | null;
}

const JAVA_ANN_RE = new RegExp("@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping|GET|POST|PUT|DELETE)\\s*(?:\\(\\s*[\"']([^\"']*)[\"'])?");
const CS_ATTR_RE = new RegExp("\\[(HttpGet|HttpPost|HttpPut|HttpDelete|HttpPatch)\\s*(?:\\(\\s*[\"']([^\"']*)[\"']\\s*\\))?\\]");
const CS_MAP_RE = new RegExp("\\.(MapGet|MapPost|MapPut|MapDelete|MapPatch)\\s*\\(\\s*[\"']([^\"']+)[\"']");
const GO_ROUTE_RE = new RegExp("^(?:[a-zA-Z0-9_]+\\.)?(GET|POST|PUT|PATCH|DELETE|HandleFunc)\\s*\\(\\s*[\"']([^\"']+)[\"']");
const RUST_ATTR_RE = new RegExp("#\\[(get|post|put|delete|patch)\\s*\\(\\s*[\"']([^\"']+)[\"']");
const PY_DEC_RE = new RegExp("@(?:app|router)\\.(get|post|put|delete|patch|route)\\s*\\(\\s*[\"']([^\"']+)[\"']");

const LANG_SPECS: Record<string, LanguageSpec> = {
  ".java": {
    id: "java",
    wasmFile: "tree-sitter-java.wasm",
    defaultAuth: ["PreAuthorize", "Secured", "RolesAllowed", "SecurityContextHolder", "requireAuth"],
    defaultSinks: ["deleteById", "deleteAll", "delete", "executeUpdate", "exec", "ProcessBuilder", "drop", "truncate"],
    routeNodeTypes: new Set(["method_declaration"]),
    extractRoute: (node: any) => {
      const m = (node.text || "").match(JAVA_ANN_RE);
      if (!m) return null;
      return "JAVA " + m[1].replace("Mapping", "").toUpperCase() + " " + (m[2] || "/");
    },
  },
  ".cs": {
    id: "csharp",
    wasmFile: "tree-sitter-c_sharp.wasm",
    defaultAuth: ["Authorize", "RequireAuthorization", "IsInRole", "AuthorizeAsync", "requireAuth"],
    defaultSinks: ["ExecuteDelete", "ExecuteDeleteAsync", "ExecuteSqlRaw", "RemoveRange", "Process.Start", "File.Delete"],
    routeNodeTypes: new Set(["method_declaration", "invocation_expression"]),
    extractRoute: (node: any) => {
      const text: string = node.text || "";
      if (node.type === "method_declaration") {
        const m = text.match(CS_ATTR_RE);
        if (!m) return null;
        return "DOTNET " + m[1].replace("Http", "").toUpperCase() + " " + (m[2] || "/");
      }
      if (node.type === "invocation_expression") {
        const m = text.match(CS_MAP_RE);
        if (!m) return null;
        return "DOTNET " + m[1].replace("Map", "").toUpperCase() + " " + m[2];
      }
      return null;
    },
  },
  ".go": {
    id: "go",
    wasmFile: "tree-sitter-go.wasm",
    defaultAuth: ["RequireAuth", "AuthMiddleware", "JWTMiddleware", "VerifyToken", "CheckPermission", "RequireAdmin"],
    defaultSinks: ["Exec", "ExecContext", "Delete", "RemoveAll", "Command", "CommandContext"],
    routeNodeTypes: new Set(["call_expression"]),
    extractRoute: (node: any) => {
      const m = (node.text || "").match(GO_ROUTE_RE);
      if (!m) return null;
      return "GO " + m[1].toUpperCase() + " " + m[2];
    },
  },
  ".rs": {
    id: "rust",
    wasmFile: "tree-sitter-rust.wasm",
    defaultAuth: ["AuthUser", "RequireAdmin", "Claims", "JwtAuth", "PermissionGuard", "verify_token"],
    defaultSinks: ["query", "execute", "Command::new", "remove_dir_all", "remove_file"],
    routeNodeTypes: new Set(["function_item"]),
    extractRoute: (node: any) => {
      let prev = node.prevNamedSibling;
      while (prev && prev.type === "attribute_item") {
        const m = prev.text.match(RUST_ATTR_RE);
        if (m) return "RUST " + m[1].toUpperCase() + " " + m[2];
        prev = prev.prevNamedSibling;
      }
      const prevLine = (node.tree?.rootNode?.text || "").split("\n")[Math.max(0, node.startPosition.row - 1)] || "";
      const lineMatch = prevLine.match(RUST_ATTR_RE);
      if (lineMatch) return "RUST " + lineMatch[1].toUpperCase() + " " + lineMatch[2];
      return null;
    },
  },
  ".py": {
    id: "python",
    wasmFile: "tree-sitter-python.wasm",
    defaultAuth: ["login_required", "permission_required", "IsAuthenticated", "verify_token", "require_auth", "require_admin"],
    defaultSinks: ["delete", "execute", "subprocess.run", "subprocess.Popen", "os.system", "eval", "exec"],
    routeNodeTypes: new Set(["decorated_definition"]),
    extractRoute: (node: any) => {
      const m = (node.text || "").match(PY_DEC_RE);
      if (!m) return null;
      return "PYTHON " + m[1].toUpperCase() + " " + m[2];
    },
  },
};

let parserInitialized = false;
const loadedLanguages = new Map<string, any>();

function resolveWasmPath(filename: string): string {
  const localBundled = path.resolve(__dirname, filename);
  if (fs.existsSync(localBundled)) return localBundled;
  try {
    const pkgDir = path.dirname(require.resolve("tree-sitter-wasms/package.json"));
    const resolved = path.join(pkgDir, "out", filename);
    if (fs.existsSync(resolved)) return resolved;
  } catch {}
  throw new Error(`Tripwire WASM grammar not found: ${filename}`);
}

async function getLanguageParser(ext: string): Promise<{ parser: any; spec: LanguageSpec } | null> {
  const spec = LANG_SPECS[ext];
  if (!spec) return null;

  if (!parserInitialized) {
    await Parser.init();
    parserInitialized = true;
  }

  let lang = loadedLanguages.get(spec.id);
  if (!lang) {
    const wasmPath = resolveWasmPath(spec.wasmFile);
    lang = await Parser.Language.load(wasmPath);
    loadedLanguages.set(spec.id, lang);
  }

  const parser = new Parser();
  parser.setLanguage(lang);
  return { parser, spec };
}

function buildRegex(items: string[]): RegExp {
  const escaped = items.map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  return new RegExp("\\b(" + escaped.join("|") + ")\\b");
}

function extractTreeSignals(
  root: any,
  authRegex: RegExp,
  sinkRegex: RegExp
): { guards: WasmSignal[]; sinks: WasmSignal[] } {
  const guardsMap = new Map<string, WasmSignal>();
  const sinksMap = new Map<string, WasmSignal>();

  function walk(node: any) {
    const text: string = node.text || "";
    if (
      node.childCount === 0 ||
      node.type.includes("identifier") ||
      node.type.includes("attribute") ||
      node.type.includes("annotation") ||
      node.type.includes("decorator")
    ) {
      const authMatch = text.match(authRegex);
      if (authMatch && !guardsMap.has(authMatch[0])) {
        guardsMap.set(authMatch[0], {
          name: authMatch[0],
          line: node.startPosition.row + 1,
          column: node.startPosition.column,
        });
      }
    }

    if (
      node.type.includes("call") ||
      node.type.includes("invocation") ||
      node.type.includes("macro_invocation") ||
      node.type === "object_creation_expression"
    ) {
      const sinkMatch = text.split("(")[0].match(sinkRegex);
      if (sinkMatch && !sinksMap.has(sinkMatch[0])) {
        sinksMap.set(sinkMatch[0], {
          name: sinkMatch[0],
          line: node.startPosition.row + 1,
          column: node.startPosition.column,
        });
      }
    }

    for (let i = 0; i < node.childCount; i++) {
      const child = node.child(i);
      if (child) walk(child);
    }
  }

  walk(root);
  return {
    guards: Array.from(guardsMap.values()),
    sinks: Array.from(sinksMap.values()),
  };
}

export function isWasmSupportedExtension(filePath: string): boolean {
  const ext = path.extname(filePath).toLowerCase();
  return Boolean(LANG_SPECS[ext]);
}

export async function analyzeWithWasm(
  sourceCode: string,
  filePath: string,
  customAuthGuards: string[] = [],
  customSinks: string[] = []
): Promise<WasmBehaviorProfile> {
  const ext = path.extname(filePath).toLowerCase();
  const loaded = await getLanguageParser(ext);
  if (!loaded) {
    return { routes: [], fileAuthGuards: [], fileSensitiveSinks: [] };
  }

  const { parser, spec } = loaded;
  const authRegex = buildRegex([...spec.defaultAuth, ...customAuthGuards]);
  const sinkRegex = buildRegex([...spec.defaultSinks, ...customSinks]);

  const tree = parser.parse(sourceCode);
  const routes: WasmRouteProfile[] = [];
  const fileSignals = extractTreeSignals(tree.rootNode, authRegex, sinkRegex);

  const classGuards: WasmSignal[] = [];
  if (ext === ".java" || ext === ".cs") {
    const headerSlice = sourceCode.split("{")[0] || "";
    const classMatch = headerSlice.match(authRegex);
    if (classMatch) {
      classGuards.push({ name: classMatch[0], line: 1, column: 0 });
    }
  }

  function findRoutes(node: any) {
    if (spec.routeNodeTypes.has(node.type)) {
      const routeName = spec.extractRoute(node);
      if (routeName) {
        const { guards, sinks } = extractTreeSignals(node, authRegex, sinkRegex);
        const mergedGuards = Array.from(
          new Map([...classGuards, ...guards].map((g) => [g.name, g])).values()
        );
        routes.push({
          route: routeName,
          framework: spec.id,
          line: node.startPosition.row + 1,
          authGuards: mergedGuards,
          sensitiveSinks: sinks,
        });
        return;
      }
    }

    for (let i = 0; i < node.childCount; i++) {
      const child = node.child(i);
      if (child) findRoutes(child);
    }
  }

  findRoutes(tree.rootNode);

  return {
    routes,
    fileAuthGuards: fileSignals.guards,
    fileSensitiveSinks: fileSignals.sinks,
  };
}
