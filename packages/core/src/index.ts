import * as ts from 'typescript';

export interface SignalOccurrence {
  name: string;
  line: number; // 1-based line number
  column: number; // 0-based column
}

export interface RouteProfile {
  route: string;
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
  line: number; // 1-based line in afterCode (or route line if guard was removed)
}

const AUTH_PATTERNS = /\b(requireAuth|requireAdmin|checkAuth|verifyToken|isAuthenticated|protect|guard)\b/;
const SINK_PATTERNS = /\b(delete|deleteMany|drop|truncate|refunds\.create|transfers\.create|exec|eval|writeFileSync)\b/;
const ROUTE_CALL_PATTERN = /^(?:app|router)\.(get|post|put|patch|delete)$/;

function getLineAndCol(sourceFile: ts.SourceFile, pos: number): { line: number; column: number } {
  const { line, character } = sourceFile.getLineAndCharacterOfPosition(pos);
  return { line: line + 1, column: character };
}

function extractSubtreeSignals(
  root: ts.Node,
  sourceFile: ts.SourceFile
): { guards: SignalOccurrence[]; sinks: SignalOccurrence[] } {
  const guardsMap = new Map<string, SignalOccurrence>();
  const sinksMap = new Map<string, SignalOccurrence>();

  function walk(node: ts.Node) {
    if (ts.isIdentifier(node) || ts.isPropertyAccessExpression(node)) {
      const text = node.getText(sourceFile);
      const match = text.match(AUTH_PATTERNS);
      if (match && !guardsMap.has(match[0])) {
        const { line, column } = getLineAndCol(sourceFile, node.getStart(sourceFile));
        guardsMap.set(match[0], { name: match[0], line, column });
      }
    }

    if (ts.isCallExpression(node)) {
      const fnName = node.expression.getText(sourceFile);
      if (SINK_PATTERNS.test(fnName) && !sinksMap.has(fnName)) {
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

export function analyzeCode(sourceCode: string): BehaviorProfile {
  const sourceFile = ts.createSourceFile(
    'file.tsx',
    sourceCode,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TSX
  );

  const routes: RouteProfile[] = [];
  const fileSignals = extractSubtreeSignals(sourceFile, sourceFile);

  function findRoutes(node: ts.Node) {
    if (ts.isCallExpression(node)) {
      const fnText = node.expression.getText(sourceFile);
      const methodMatch = fnText.match(ROUTE_CALL_PATTERN);

      if (methodMatch && node.arguments.length > 0) {
        const firstArg = node.arguments[0];
        if (ts.isStringLiteralLike(firstArg) && firstArg.text.startsWith('/')) {
          const { line } = getLineAndCol(sourceFile, node.getStart(sourceFile));
          const { guards, sinks } = extractSubtreeSignals(node, sourceFile);
          routes.push({
            route: `${methodMatch[1].toUpperCase()} ${firstArg.text}`,
            line,
            authGuards: guards,
            sensitiveSinks: sinks,
          });
          return;
        }
      }
    }

    ts.forEachChild(node, findRoutes);
  }

  findRoutes(sourceFile);

  return {
    routes,
    fileAuthGuards: fileSignals.guards,
    fileSensitiveSinks: fileSignals.sinks,
  };
}

export function diffBehavior(beforeCode: string, afterCode: string): BehavioralDelta[] {
  const before = analyzeCode(beforeCode);
  const after = analyzeCode(afterCode);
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
          line: afterRoute.line, // Points directly to the route declaration line in the editor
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

  // Fallback for non-route service/helper modules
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
