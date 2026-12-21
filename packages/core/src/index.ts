import * as ts from 'typescript';
import * as fs from 'fs';
import * as path from 'path';
import { analyzeWithWasm, isWasmSupportedExtension } from './wasm-analyzer';

export type GuardScope = 'handler' | 'class' | 'router';

export interface SignalOccurrence {
  name: string;
  line: number;
  column: number;
  scope?: GuardScope;
  ownerName?: string;
  sourceLine?: number;
}

export interface RouteProfile {
  route: string;
  framework: string;
  line: number;
  authGuards: SignalOccurrence[];
  sensitiveSinks: SignalOccurrence[];
  handlerName?: string;
}

export interface BehaviorProfile {
  routes: RouteProfile[];
  fileAuthGuards: SignalOccurrence[];
  fileSensitiveSinks: SignalOccurrence[];
}

export interface BehavioralDelta {
  severity: 'HIGH' | 'MEDIUM';
  type: 'AUTH_GUARD_REMOVED' | 'NEW_SENSITIVE_SINK' | 'NEW_ROUTE_EXPOSED';
  detail: string;
  line: number;
  scope?: GuardScope;
  ownerName?: string;
  sourceLine?: number;
}

export interface TripwireConfig {
  customAuthGuards: string[];
  customSinks: string[];
  ignorePaths: string[];
  includeTests?: boolean;
}

const DEFAULT_TEST_PATH_PATTERNS: RegExp[] = [
  /(?:^|\/)(?:test|tests|__tests__|spec|specs|e2e|fixtures|docs_src)(?:\/|$)/i,
  /_test\.(?:go|py|rs)$/i,
  /(?:^|\/)test_[^/]+\.py$/i,
  /\.(?:test|spec)\.[cm]?[jt]sx?$/i,
  /(?:Test|Tests|Spec)\.(?:java|cs)$/,
];

const DB_SINK_RECEIVER_RE = /\b(db|database|prisma|knex|mongoose|sequelize|typeorm|drizzle|repo|repository|collection|model|store|table|bucket|storage|users|orders|accounts|invoices|records|entities)\b/i;

export function isIgnoredFilePath(
  filePath: string,
  customIgnorePaths: string[] = [],
  includeTests: boolean = false
): boolean {
  const normalized = filePath.replace(/\\/g, "/");
  if (normalized.includes("node_modules/") || normalized.includes("/dist/")) return true;
  if (customIgnorePaths.some((p) => p && (normalized.startsWith(p) || normalized.includes(`/${p}`)))) {
    return true;
  }
  if (!includeTests && DEFAULT_TEST_PATH_PATTERNS.some((re) => re.test(normalized))) {
    return true;
  }
  return false;
}

const DEFAULT_AUTH_NAMES = [
  'requireAuth',
  'requireAdmin',
  'checkAuth',
  'verifyToken',
  'isAuthenticated',
  'protect',
  'guard',
  'UseGuards',
  'protectedProcedure',
  'adminProcedure',
  'getServerSession',
  'currentUser',
  'auth',
];

const DEFAULT_SINK_NAMES = [
  'delete',
  'deleteMany',
  'drop',
  'truncate',
  'refunds.create',
  'transfers.create',
  'exec',
  'execSync',
  'eval',
  'writeFileSync',
];

const EXPRESS_ROUTE_PATTERN = /^([a-zA-Z_$][\w$]*)\.(get|post|put|patch|delete)$/;
const ROUTER_USE_PATTERN = /^([a-zA-Z_$][\w$]*)\.use$/;
const NEXTJS_HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
const NESTJS_ROUTE_DECORATORS = new Set(['Get', 'Post', 'Put', 'Patch', 'Delete']);

export function loadTripwireConfig(startDir: string = process.cwd()): TripwireConfig {
  const config: TripwireConfig = {
    customAuthGuards: [],
    customSinks: [],
    ignorePaths: [],
  };

  let current = path.resolve(startDir);
  while (true) {
    const candidate = path.join(current, '.tripwire.yml');
    if (fs.existsSync(candidate)) {
      const raw = fs.readFileSync(candidate, 'utf-8');
      let section: keyof TripwireConfig | null = null;
      for (const line of raw.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        if (trimmed.startsWith('customAuthGuards:')) section = 'customAuthGuards';
        else if (trimmed.startsWith('customSinks:')) section = 'customSinks';
        else if (trimmed.startsWith('ignorePaths:')) section = 'ignorePaths';
        else if (trimmed.startsWith('- ') && section) {
          config[section].push(trimmed.slice(2).replace(/['"`]/g, '').trim());
        }
      }
      break;
    }
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }

  return config;
}

function buildRegex(items: string[]): RegExp {
  const escaped = items.map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  return new RegExp(`\\b(${escaped.join('|')})\\b`);
}

function getLineAndCol(sourceFile: ts.SourceFile, pos: number): { line: number; column: number } {
  const { line, character } = sourceFile.getLineAndCharacterOfPosition(pos);
  return { line: line + 1, column: character };
}

function extractSubtreeSignals(
  root: ts.Node,
  sourceFile: ts.SourceFile,
  authRegex: RegExp,
  sinkRegex: RegExp
): { guards: SignalOccurrence[]; sinks: SignalOccurrence[] } {
  const guardsMap = new Map<string, SignalOccurrence>();
  const sinksMap = new Map<string, SignalOccurrence>();

  function walk(node: ts.Node) {
    if (ts.isIdentifier(node) || ts.isPropertyAccessExpression(node)) {
      // Avoid matching bare variable declaration names like `const auth = null`
      const isVarDeclName =
        node.parent && ts.isVariableDeclaration(node.parent) && node.parent.name === node;
      if (!isVarDeclName) {
        const text = node.getText(sourceFile);
        const match = text.match(authRegex);
        if (match && !guardsMap.has(match[0])) {
          const { line, column } = getLineAndCol(sourceFile, node.getStart(sourceFile));
          guardsMap.set(match[0], { name: match[0], line, column });
        }
      }
    }

    if (ts.isCallExpression(node)) {
      const fnName = node.expression.getText(sourceFile);
      if (sinkRegex.test(fnName) && !sinksMap.has(fnName)) {
        let isRelevantSink = true;
        if (ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "delete") {
          const receiverText = node.expression.expression.getText(sourceFile);
          const firstArg = node.arguments[0];
          const hasObjectFilterArg = Boolean(firstArg && ts.isObjectLiteralExpression(firstArg));
          isRelevantSink = DB_SINK_RECEIVER_RE.test(receiverText) || hasObjectFilterArg;
        }
        if (isRelevantSink) {
          const { line, column } = getLineAndCol(sourceFile, node.getStart(sourceFile));
          sinksMap.set(fnName, { name: fnName, line, column });
        }
      }
    }

    ts.forEachChild(node, walk);
  }

  walk(root);
  return {
    guards: Array.from(guardsMap.values()),
    sinks: Array.from(sinksMap.values()),
  };
}

export async function analyzeCode(
  sourceCode: string,
  filePath: string = 'file.tsx',
  config?: TripwireConfig
): Promise<BehaviorProfile> {
  const resolvedConfig = config || loadTripwireConfig();

  // Route non-JS/TS languages (Java, C#, Go, Rust, Python) to WASM Tree-sitter
  if (isWasmSupportedExtension(filePath)) {
    return analyzeWithWasm(
      sourceCode,
      filePath,
      resolvedConfig.customAuthGuards,
      resolvedConfig.customSinks
    );
  }

  const authRegex = buildRegex([...DEFAULT_AUTH_NAMES, ...resolvedConfig.customAuthGuards]);
  const sinkRegex = buildRegex([...DEFAULT_SINK_NAMES, ...resolvedConfig.customSinks]);

  const sourceFile = ts.createSourceFile(
    filePath,
    sourceCode,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TSX
  );

  const routes: RouteProfile[] = [];
  const fileSignals = extractSubtreeSignals(sourceFile, sourceFile, authRegex, sinkRegex);

  // Detect per-router middleware: adminRouter.use(requireAdmin)
  const routerGuardsByName = new Map<string, SignalOccurrence[]>();
  ts.forEachChild(sourceFile, (node) => {
    if (ts.isExpressionStatement(node) && ts.isCallExpression(node.expression)) {
      const fnText = node.expression.expression.getText(sourceFile);
      const useMatch = fnText.match(ROUTER_USE_PATTERN);
      if (useMatch) {
        const routerName = useMatch[1];
        const { line: useLine } = getLineAndCol(sourceFile, node.expression.getStart(sourceFile));
        const { guards } = extractSubtreeSignals(node.expression, sourceFile, authRegex, sinkRegex);
        const scoped = guards.map((g) => ({
          ...g,
          scope: 'router' as const,
          ownerName: routerName,
          sourceLine: useLine,
        }));
        const existing = routerGuardsByName.get(routerName) || [];
        routerGuardsByName.set(routerName, [...existing, ...scoped]);
      }
    }
  });

  function findRoutes(node: ts.Node, classGuards: SignalOccurrence[] = []) {
    if (ts.isCallExpression(node)) {
      const fnText = node.expression.getText(sourceFile);
      const methodMatch = fnText.match(EXPRESS_ROUTE_PATTERN);

      if (methodMatch && node.arguments.length > 0) {
        const routerName = methodMatch[1];
        const firstArg = node.arguments[0];
        if (ts.isStringLiteralLike(firstArg) && firstArg.text.startsWith('/')) {
          const { line } = getLineAndCol(sourceFile, node.getStart(sourceFile));
          const { guards, sinks } = extractSubtreeSignals(node, sourceFile, authRegex, sinkRegex);
          const inheritedRouterGuards = routerGuardsByName.get(routerName) || [];
          const handlerGuards = guards.map((g) => ({ ...g, scope: 'handler' as const }));
          const mergedGuards = Array.from(
            new Map([...inheritedRouterGuards, ...handlerGuards].map((g) => [g.name, g])).values()
          );

          const lastArg = node.arguments[node.arguments.length - 1];
          const handlerName = lastArg && ts.isIdentifier(lastArg) ? lastArg.text : undefined;

          routes.push({
            route: `${methodMatch[2].toUpperCase()} ${firstArg.text}`,
            framework: 'express',
            line,
            authGuards: mergedGuards,
            sensitiveSinks: sinks,
            handlerName,
          });
          return;
        }
      }
    }

    if (ts.isFunctionDeclaration(node) && node.name && NEXTJS_HTTP_METHODS.has(node.name.text)) {
      const isExported = node.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
      if (isExported) {
        const { line } = getLineAndCol(sourceFile, node.getStart(sourceFile));
        const { guards, sinks } = extractSubtreeSignals(node, sourceFile, authRegex, sinkRegex);
        routes.push({
          route: `NEXTJS ${node.name.text}`,
          framework: 'nextjs',
          line,
          authGuards: guards.map((g) => ({ ...g, scope: 'handler' as const })),
          sensitiveSinks: sinks,
          handlerName: node.name.text,
        });
        return;
      }
    }

    if (ts.isPropertyAssignment(node) && ts.isIdentifier(node.name)) {
      const initText = node.initializer.getText(sourceFile);
      if (/\b(publicProcedure|protectedProcedure|adminProcedure)\b/.test(initText)) {
        const { line } = getLineAndCol(sourceFile, node.getStart(sourceFile));
        const { guards, sinks } = extractSubtreeSignals(node, sourceFile, authRegex, sinkRegex);
        routes.push({
          route: `TRPC ${node.name.text}`,
          framework: 'trpc',
          line,
          authGuards: guards.map((g) => ({ ...g, scope: 'handler' as const })),
          sensitiveSinks: sinks,
          handlerName: node.name.text,
        });
        return;
      }
    }

    if (ts.isClassDeclaration(node)) {
      const className = node.name?.text;
      const decorators = ts.getDecorators(node) || [];
      let inheritedGuards: SignalOccurrence[] = [];
      for (const dec of decorators) {
        const { line: decLine } = getLineAndCol(sourceFile, dec.getStart(sourceFile));
        const { guards } = extractSubtreeSignals(dec, sourceFile, authRegex, sinkRegex);
        inheritedGuards = inheritedGuards.concat(
          guards.map((g) => ({
            ...g,
            scope: 'class' as const,
            ownerName: className,
            sourceLine: decLine,
          }))
        );
      }
      ts.forEachChild(node, (child) => findRoutes(child, inheritedGuards));
      return;
    }

    if (ts.isMethodDeclaration(node) && ts.isIdentifier(node.name)) {
      const decorators = ts.getDecorators(node) || [];
      let routeDecorator: { method: string; subPath: string } | null = null;
      let methodGuards: SignalOccurrence[] = [...classGuards];

      for (const dec of decorators) {
        if (ts.isCallExpression(dec.expression) && ts.isIdentifier(dec.expression.expression)) {
          const decName = dec.expression.expression.text;
          if (NESTJS_ROUTE_DECORATORS.has(decName)) {
            const arg = dec.expression.arguments[0];
            const subPath = arg && ts.isStringLiteralLike(arg) ? arg.text : '/';
            routeDecorator = { method: decName.toUpperCase(), subPath };
          }
        }
        const { guards } = extractSubtreeSignals(dec, sourceFile, authRegex, sinkRegex);
        methodGuards = methodGuards.concat(
          guards.map((g) => ({ ...g, scope: 'handler' as const }))
        );
      }

      if (routeDecorator) {
        const { line } = getLineAndCol(sourceFile, node.getStart(sourceFile));
        const { guards, sinks } = extractSubtreeSignals(node, sourceFile, authRegex, sinkRegex);
        const bodyGuards = guards.map((g) => ({ ...g, scope: 'handler' as const }));
        const mergedGuards = Array.from(
          new Map([...methodGuards, ...bodyGuards].map((g) => [g.name, g])).values()
        );
        routes.push({
          route: `NESTJS ${routeDecorator.method} ${routeDecorator.subPath}`,
          framework: 'nestjs',
          line,
          authGuards: mergedGuards,
          sensitiveSinks: sinks,
          handlerName: node.name.text,
        });
        return;
      }
    }

    ts.forEachChild(node, (child) => findRoutes(child, classGuards));
  }

  findRoutes(sourceFile);

  return {
    routes,
    fileAuthGuards: fileSignals.guards,
    fileSensitiveSinks: fileSignals.sinks,
  };
}

export async function diffBehavior(
  beforeCode: string,
  afterCode: string,
  filePathOrConfig?: string | TripwireConfig,
  maybeConfig?: TripwireConfig
): Promise<BehavioralDelta[]> {
  const filePath = typeof filePathOrConfig === 'string' ? filePathOrConfig : 'file.tsx';
  const resolvedConfig =
    (typeof filePathOrConfig === 'object' ? filePathOrConfig : maybeConfig) ||
    loadTripwireConfig();

  if (isIgnoredFilePath(filePath, resolvedConfig.ignorePaths, Boolean(resolvedConfig.includeTests))) {
    return [];
  }

  const before = await analyzeCode(beforeCode, filePath, resolvedConfig);
  const after = await analyzeCode(afterCode, filePath, resolvedConfig);
  const deltas: BehavioralDelta[] = [];

  const beforeRouteMap = new Map(before.routes.map((r) => [r.route, r]));
  const beforeByHandler = new Map(
    before.routes.filter((r) => r.handlerName).map((r) => [r.handlerName!, r])
  );

  for (const afterRoute of after.routes) {
    const prevRoute =
      beforeRouteMap.get(afterRoute.route) ||
      (afterRoute.handlerName ? beforeByHandler.get(afterRoute.handlerName) : undefined);
    const afterGuardNames = new Set(afterRoute.authGuards.map((g) => g.name));
    const prevSinkNames = new Set(prevRoute ? prevRoute.sensitiveSinks.map((s) => s.name) : []);

    if (!prevRoute) {
      if (afterRoute.authGuards.length === 0) {
        deltas.push({
          severity: 'HIGH',
          type: 'NEW_ROUTE_EXPOSED',
          detail: `New route '${afterRoute.route}' added without any detected auth guard`,
          line: afterRoute.line,
        });
      }
      for (const sink of afterRoute.sensitiveSinks) {
        deltas.push({
          severity: 'MEDIUM',
          type: 'NEW_SENSITIVE_SINK',
          detail: `New route '${afterRoute.route}' invokes sensitive operation '${sink.name}'`,
          line: sink.line,
        });
      }
      continue;
    }

    for (const guard of prevRoute.authGuards) {
      if (!afterGuardNames.has(guard.name)) {
        deltas.push({
          severity: 'HIGH',
          type: 'AUTH_GUARD_REMOVED',
          detail: `Auth guard '${guard.name}' was removed from '${afterRoute.route}'`,
          line: afterRoute.line,
          ...(guard.scope ? { scope: guard.scope } : {}),
          ...(guard.ownerName ? { ownerName: guard.ownerName } : {}),
          ...(guard.sourceLine ? { sourceLine: guard.sourceLine } : {}),
        });
      }
    }

    for (const sink of afterRoute.sensitiveSinks) {
      if (!prevSinkNames.has(sink.name)) {
        deltas.push({
          severity: 'MEDIUM',
          type: 'NEW_SENSITIVE_SINK',
          detail: `Sensitive operation '${sink.name}' added inside '${afterRoute.route}'`,
          line: sink.line,
        });
      }
    }
  }

  if (before.routes.length === 0 && after.routes.length === 0) {
    const afterGuardNames = new Set(after.fileAuthGuards.map((g) => g.name));
    const beforeSinkNames = new Set(before.fileSensitiveSinks.map((s) => s.name));

    for (const guard of before.fileAuthGuards) {
      if (!afterGuardNames.has(guard.name)) {
        deltas.push({
          severity: 'HIGH',
          type: 'AUTH_GUARD_REMOVED',
          detail: `Auth guard '${guard.name}' was removed from module`,
          line: Math.min(guard.line, Math.max(1, afterCode.split('\n').length)),
        });
      }
    }
    for (const sink of after.fileSensitiveSinks) {
      if (!beforeSinkNames.has(sink.name)) {
        deltas.push({
          severity: 'MEDIUM',
          type: 'NEW_SENSITIVE_SINK',
          detail: `New sensitive operation introduced: '${sink.name}'`,
          line: sink.line,
        });
      }
    }
  }

  return deltas;
}