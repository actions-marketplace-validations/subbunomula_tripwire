import Parser from 'tree-sitter';
import TypeScript from 'tree-sitter-typescript';

export interface RouteProfile {
  route: string;
  authGuards: string[];
  sensitiveSinks: string[];
}

export interface BehaviorProfile {
  routes: RouteProfile[];
  fileAuthGuards: string[];
  fileSensitiveSinks: string[];
}

export interface BehavioralDelta {
  severity: 'HIGH' | 'MEDIUM';
  type: 'AUTH_GUARD_REMOVED' | 'NEW_SENSITIVE_SINK' | 'NEW_ROUTE_EXPOSED';
  detail: string;
}

const AUTH_PATTERNS = /\b(requireAuth|requireAdmin|checkAuth|verifyToken|isAuthenticated|protect|guard)\b/;
const SINK_PATTERNS = /\b(delete|deleteMany|drop|truncate|refunds\.create|transfers\.create|exec|eval|writeFileSync)\b/;
const ROUTE_CALL_PATTERN = /^(?:app|router)\.(get|post|put|patch|delete)$/;

function extractSubtreeSignals(root: Parser.SyntaxNode): { guards: string[]; sinks: string[] } {
  const guards = new Set<string>();
  const sinks = new Set<string>();

  function walk(node: Parser.SyntaxNode) {
    if (node.type === 'identifier' || node.type === 'member_expression') {
      const match = node.text.match(AUTH_PATTERNS);
      if (match) guards.add(match[0]);
    }
    if (node.type === 'call_expression') {
      const fnName = node.childForFieldName('function')?.text || '';
      if (SINK_PATTERNS.test(fnName)) sinks.add(fnName);
    }
    for (let i = 0; i < node.childCount; i++) {
      const child = node.child(i);
      if (child) walk(child);
    }
  }

  walk(root);
  return { guards: Array.from(guards), sinks: Array.from(sinks) };
}

export function analyzeCode(sourceCode: string): BehaviorProfile {
  const parser = new Parser();
  parser.setLanguage(TypeScript.typescript as any);
  const tree = parser.parse(sourceCode);

  const routes: RouteProfile[] = [];
  const fileSignals = extractSubtreeSignals(tree.rootNode);

  function findRoutes(node: Parser.SyntaxNode) {
    if (node.type === 'call_expression') {
      const fnText = node.childForFieldName('function')?.text || '';
      const methodMatch = fnText.match(ROUTE_CALL_PATTERN);
      const argsNode = node.childForFieldName('arguments');

      if (methodMatch && argsNode && argsNode.namedChildCount > 0) {
        const firstArg = argsNode.namedChild(0)?.text.replace(/['"`]/g, '') || '';
        if (firstArg.startsWith('/')) {
          const { guards, sinks } = extractSubtreeSignals(argsNode);
          routes.push({
            route: `${methodMatch[1].toUpperCase()} ${firstArg}`,
            authGuards: guards,
            sensitiveSinks: sinks,
          });
          return; // Route subtree already inspected
        }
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

export function diffBehavior(beforeCode: string, afterCode: string): BehavioralDelta[] {
  const before = analyzeCode(beforeCode);
  const after = analyzeCode(afterCode);
  const deltas: BehavioralDelta[] = [];

  const beforeRouteMap = new Map(before.routes.map((r) => [r.route, r]));

  for (const afterRoute of after.routes) {
    const prevRoute = beforeRouteMap.get(afterRoute.route);

    if (!prevRoute) {
      if (afterRoute.authGuards.length === 0) {
        deltas.push({
          severity: 'HIGH',
          type: 'NEW_ROUTE_EXPOSED',
          detail: `New route '${afterRoute.route}' added without any detected auth guard`,
        });
      }
      for (const sink of afterRoute.sensitiveSinks) {
        deltas.push({
          severity: 'MEDIUM',
          type: 'NEW_SENSITIVE_SINK',
          detail: `New route '${afterRoute.route}' invokes sensitive operation '${sink}'`,
        });
      }
      continue;
    }

    for (const guard of prevRoute.authGuards) {
      if (!afterRoute.authGuards.includes(guard)) {
        deltas.push({
          severity: 'HIGH',
          type: 'AUTH_GUARD_REMOVED',
          detail: `Auth guard '${guard}' was removed from '${afterRoute.route}'`,
        });
      }
    }

    for (const sink of afterRoute.sensitiveSinks) {
      if (!prevRoute.sensitiveSinks.includes(sink)) {
        deltas.push({
          severity: 'MEDIUM',
          type: 'NEW_SENSITIVE_SINK',
          detail: `Sensitive operation '${sink}' added inside '${afterRoute.route}'`,
        });
      }
    }
  }

  // Fallback for non-route service/helper files
  if (before.routes.length === 0 && after.routes.length === 0) {
    for (const guard of before.fileAuthGuards) {
      if (!after.fileAuthGuards.includes(guard)) {
        deltas.push({
          severity: 'HIGH',
          type: 'AUTH_GUARD_REMOVED',
          detail: `Auth guard '${guard}' was removed from module`,
        });
      }
    }
    for (const sink of after.fileSensitiveSinks) {
      if (!before.fileSensitiveSinks.includes(sink)) {
        deltas.push({
          severity: 'MEDIUM',
          type: 'NEW_SENSITIVE_SINK',
          detail: `New sensitive operation introduced: '${sink}'`,
        });
      }
    }
  }

  return deltas;
}
