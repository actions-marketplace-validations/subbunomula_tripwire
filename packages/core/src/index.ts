import * as ts from 'typescript';
import * as fs from 'fs';
import * as path from 'path';

export interface SignalOccurrence {
  name: string;
  line: number;
  column: number;
}

export interface RouteProfile {
  route: string;
  framework: 'express' | 'nextjs' | 'nestjs' | 'trpc';
  line: number;
  authGuards: SignalOccurrence[];
  sensitiveSinks: SignalOccurrence[];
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
}

export interface TripwireConfig {
  customAuthGuards: string[];
  customSinks: string[];
  ignorePaths: string[];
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

const EXPRESS_ROUTE_PATTERN = /^(?:app|router|server)\.(get|post|put|patch|delete)$/;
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
      const text = node.getText(sourceFile);
      const match = text.match(authRegex);
      if (match && !guardsMap.has(match[0])) {
        const { line, column } = getLineAndCol(sourceFile, node.getStart(sourceFile));
        guardsMap.set(match[0], { name: match[0], line, column });
      }
    }

    if (ts.isCallExpression(node)) {
      const fnName = node.expression.getText(sourceFile);
      if (sinkRegex.test(fnName) && !sinksMap.has(fnName)) {
        const { line, column } = getLineAndCol(sourceFile, node.getStart(sourceFile));
        sinksMap.set(fnName, { name: fnName, line, column });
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

export function analyzeCode(sourceCode: string, config?: TripwireConfig): BehaviorProfile {
  const resolvedConfig = config || loadTripwireConfig();
  const authRegex = buildRegex([...DEFAULT_AUTH_NAMES, ...resolvedConfig.customAuthGuards]);
  const sinkRegex = buildRegex([...DEFAULT_SINK_NAMES, ...resolvedConfig.customSinks]);

  const sourceFile = ts.createSourceFile(
    'file.tsx',
    sourceCode,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TSX
  );

  const routes: RouteProfile[] = [];
  const fileSignals = extractSubtreeSignals(sourceFile, sourceFile, authRegex, sinkRegex);

  function findRoutes(node: ts.Node, classGuards: SignalOccurrence[] = []) {
    // 1. Express / Fastify / Hono: app.post('/path', guard, handler)
    if (ts.isCallExpression(node)) {
      const fnText = node.expression.getText(sourceFile);
      const methodMatch = fnText.match(EXPRESS_ROUTE_PATTERN);

      if (methodMatch && node.arguments.length > 0) {
        const firstArg = node.arguments[0];
        if (ts.isStringLiteralLike(firstArg) && firstArg.text.startsWith('/')) {
          const { line } = getLineAndCol(sourceFile, node.getStart(sourceFile));
          const { guards, sinks } = extractSubtreeSignals(node, sourceFile, authRegex, sinkRegex);
          routes.push({
            route: `${methodMatch[1].toUpperCase()} ${firstArg.text}`,
            framework: 'express',
            line,
            authGuards: guards,
            sensitiveSinks: sinks,
          });
          return;
        }
      }
    }

    // 2. Next.js App Router: export async function POST(req) { ... }
    if (ts.isFunctionDeclaration(node) && node.name && NEXTJS_HTTP_METHODS.has(node.name.text)) {
      const isExported = node.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
      if (isExported) {
        const { line } = getLineAndCol(sourceFile, node.getStart(sourceFile));
        const { guards, sinks } = extractSubtreeSignals(node, sourceFile, authRegex, sinkRegex);
        routes.push({
          route: `NEXTJS ${node.name.text}`,
          framework: 'nextjs',
          line,
          authGuards: guards,
          sensitiveSinks: sinks,
        });
        return;
      }
    }

    // 3. tRPC Procedure assignments: deleteUser: protectedProcedure.mutation(...)
    if (ts.isPropertyAssignment(node) && ts.isIdentifier(node.name)) {
      const initText = node.initializer.getText(sourceFile);
      if (/\b(publicProcedure|protectedProcedure|adminProcedure)\b/.test(initText)) {
        const { line } = getLineAndCol(sourceFile, node.getStart(sourceFile));
        const { guards, sinks } = extractSubtreeSignals(node, sourceFile, authRegex, sinkRegex);
        routes.push({
          route: `TRPC ${node.name.text}`,
          framework: 'trpc',
          line,
          authGuards: guards,
          sensitiveSinks: sinks,
        });
        return;
      }
    }

    // 4. NestJS Controller & Route Decorators: @UseGuards(...) + @Post('refund')
    if (ts.isClassDeclaration(node)) {
      const decorators = ts.getDecorators(node) || [];
      let inheritedGuards: SignalOccurrence[] = [];
      for (const dec of decorators) {
        const { guards } = extractSubtreeSignals(dec, sourceFile, authRegex, sinkRegex);
        inheritedGuards = inheritedGuards.concat(guards);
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
        methodGuards = methodGuards.concat(guards);
      }

      if (routeDecorator) {
        const { line } = getLineAndCol(sourceFile, node.getStart(sourceFile));
        const { guards, sinks } = extractSubtreeSignals(node, sourceFile, authRegex, sinkRegex);
        const mergedGuards = Array.from(
          new Map([...methodGuards, ...guards].map((g) => [g.name, g])).values()
        );
        routes.push({
          route: `NESTJS ${routeDecorator.method} ${routeDecorator.subPath}`,
          framework: 'nestjs',
          line,
          authGuards: mergedGuards,
          sensitiveSinks: sinks,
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

export function diffBehavior(
  beforeCode: string,
  afterCode: string,
  config?: TripwireConfig
): BehavioralDelta[] {
  const resolvedConfig = config || loadTripwireConfig();
  const before = analyzeCode(beforeCode, resolvedConfig);
  const after = analyzeCode(afterCode, resolvedConfig);
  const deltas: BehavioralDelta[] = [];

  const beforeRouteMap = new Map(before.routes.map((r) => [r.route, r]));

  for (const afterRoute of after.routes) {
    const prevRoute = beforeRouteMap.get(afterRoute.route);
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
