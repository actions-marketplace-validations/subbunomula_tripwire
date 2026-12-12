import Parser from 'tree-sitter';
import TypeScript from 'tree-sitter-typescript';

export interface BehaviorProfile {
  routes: string[];
  authGuards: string[];
  sensitiveSinks: string[];
}

export interface BehavioralDelta {
  severity: 'HIGH' | 'MEDIUM';
  type: 'AUTH_GUARD_REMOVED' | 'NEW_SENSITIVE_SINK' | 'NEW_ROUTE_EXPOSED';
  detail: string;
}

const AUTH_PATTERNS = /\b(requireAuth|requireAdmin|checkAuth|verifyToken|isAuthenticated|protect|guard)\b/;
const SINK_PATTERNS = /\b(delete|deleteMany|drop|truncate|refunds\.create|transfers\.create|exec|eval|writeFileSync)\b/;
const ROUTE_PATTERNS = /\.(get|post|put|patch|delete)\s*\(\s*['"`]([^'"`]+)['"`]/;

export function analyzeCode(sourceCode: string): BehaviorProfile {
  const parser = new Parser();
  parser.setLanguage(TypeScript.typescript as any);
  const tree = parser.parse(sourceCode);

  const routes = new Set<string>();
  const authGuards = new Set<string>();
  const sensitiveSinks = new Set<string>();

  function walk(node: Parser.SyntaxNode) {
    // 1. Detect auth guards passed as middleware arguments OR called as functions
    if (node.type === 'identifier' || node.type === 'member_expression') {
      const match = node.text.match(AUTH_PATTERNS);
      if (match) {
        authGuards.add(match[0]);
      }
    }

    // 2. Detect HTTP routes and sensitive execution sinks
    if (node.type === 'call_expression') {
      const routeMatch = node.text.match(ROUTE_PATTERNS);
      if (routeMatch) {
        routes.add(`${routeMatch[1].toUpperCase()} ${routeMatch[2]}`);
      }

      const fnName = node.childForFieldName('function')?.text || '';
      if (SINK_PATTERNS.test(fnName)) {
        sensitiveSinks.add(fnName);
      }
    }

    for (let i = 0; i < node.childCount; i++) {
      const child = node.child(i);
      if (child) walk(child);
    }
  }

  walk(tree.rootNode);

  return {
    routes: Array.from(routes),
    authGuards: Array.from(authGuards),
    sensitiveSinks: Array.from(sensitiveSinks),
  };
}

export function diffBehavior(beforeCode: string, afterCode: string): BehavioralDelta[] {
  const before = analyzeCode(beforeCode);
  const after = analyzeCode(afterCode);
  const deltas: BehavioralDelta[] = [];

  for (const guard of before.authGuards) {
    if (!after.authGuards.includes(guard)) {
      deltas.push({
        severity: 'HIGH',
        type: 'AUTH_GUARD_REMOVED',
        detail: `Auth guard '${guard}' was removed (routes affected: ${after.routes.join(', ') || 'module scope'})`,
      });
    }
  }

  for (const sink of after.sensitiveSinks) {
    if (!before.sensitiveSinks.includes(sink)) {
      deltas.push({
        severity: 'MEDIUM',
        type: 'NEW_SENSITIVE_SINK',
        detail: `New sensitive operation introduced: '${sink}'`,
      });
    }
  }

  for (const route of after.routes) {
    if (!before.routes.includes(route) && after.authGuards.length === 0) {
      deltas.push({
        severity: 'HIGH',
        type: 'NEW_ROUTE_EXPOSED',
        detail: `New route '${route}' added without any detected auth guard`,
      });
    }
  }

  return deltas;
}
