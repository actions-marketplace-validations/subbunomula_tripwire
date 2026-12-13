import { BehavioralDelta } from '@subbunomula/tripwire-core';

export interface FileReport {
  file: string;
  deltas: BehavioralDelta[];
}

export interface SarifOptions {
  toolVersion: string;
  informationUri?: string;
}

interface SarifRuleDescriptor {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  defaultConfiguration: { level: 'error' | 'warning' | 'note' };
  properties: {
    tags: string[];
    precision: 'high' | 'medium';
    'security-severity': string;
  };
}

const KNOWN_RULES: Record<string, SarifRuleDescriptor> = {
  AUTH_GUARD_REMOVED: {
    id: 'AUTH_GUARD_REMOVED',
    name: 'AuthGuardRemoved',
    shortDescription: {
      text: 'Authentication or authorization guard removed from endpoint',
    },
    fullDescription: {
      text: 'An existing route or handler had its authentication middleware, decorator, extractor, or guard removed compared to the base revision.',
    },
    defaultConfiguration: { level: 'error' },
    properties: {
      tags: ['security', 'access-control', 'tripwire'],
      precision: 'high',
      'security-severity': '8.0',
    },
  },
  NEW_ROUTE_EXPOSED: {
    id: 'NEW_ROUTE_EXPOSED',
    name: 'NewRouteExposed',
    shortDescription: {
      text: 'New route or endpoint exposed without an auth guard',
    },
    fullDescription: {
      text: 'A newly added HTTP route or RPC handler has no recognized authentication or authorization guard attached.',
    },
    defaultConfiguration: { level: 'error' },
    properties: {
      tags: ['security', 'access-control', 'tripwire'],
      precision: 'high',
      'security-severity': '7.5',
    },
  },
  NEW_SENSITIVE_SINK: {
    id: 'NEW_SENSITIVE_SINK',
    name: 'NewSensitiveSink',
    shortDescription: {
      text: 'Destructive or sensitive operation introduced',
    },
    fullDescription: {
      text: 'A destructive database mutation, payment action, raw SQL execution, or shell/file execution sink was introduced in the diff.',
    },
    defaultConfiguration: { level: 'warning' },
    properties: {
      tags: ['security', 'data-integrity', 'tripwire'],
      precision: 'medium',
      'security-severity': '5.5',
    },
  },
};

function mapSeverityToLevel(severity: string): 'error' | 'warning' | 'note' {
  switch (severity.toUpperCase()) {
    case 'HIGH':
    case 'CRITICAL':
      return 'error';
    case 'MEDIUM':
      return 'warning';
    default:
      return 'note';
  }
}

function normalizeUri(filePath: string): string {
  return filePath.replace(/\\/g, '/').replace(/^\.\//, '');
}

function computeFingerprint(file: string, d: BehavioralDelta): string {
  const payload = `${d.type}:${normalizeUri(file)}:${d.line}:${d.detail}`;
  let h1 = 0x811c9dc5;
  let h2 = 0x811c9dc5;
  for (let i = 0; i < payload.length; i++) {
    const ch = payload.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= ch ^ (i & 0xff);
    h2 = Math.imul(h2, 0x01000193);
  }
  return (h1 >>> 0).toString(16).padStart(8, '0') + (h2 >>> 0).toString(16).padStart(8, '0');
}

export function buildSarifLog(reports: FileReport[], options: SarifOptions) {
  const ruleMap = new Map<string, SarifRuleDescriptor>(Object.entries(KNOWN_RULES));
  const results: Array<Record<string, unknown>> = [];

  for (const report of reports) {
    const uri = normalizeUri(report.file);
    for (const d of report.deltas) {
      if (!ruleMap.has(d.type)) {
        ruleMap.set(d.type, {
          id: d.type,
          name: d.type,
          shortDescription: { text: `Tripwire behavioral shift: ${d.type}` },
          fullDescription: { text: d.detail },
          defaultConfiguration: { level: mapSeverityToLevel(d.severity) },
          properties: {
            tags: ['security', 'tripwire'],
            precision: 'medium',
            'security-severity': d.severity === 'HIGH' ? '8.0' : '5.5',
          },
        });
      }

      results.push({
        ruleId: d.type,
        level: mapSeverityToLevel(d.severity),
        message: { text: d.detail },
        locations: [
          {
            physicalLocation: {
              artifactLocation: {
                uri,
                uriBaseId: '%SRCROOT%',
              },
              region: {
                startLine: Math.max(1, d.line || 1),
              },
            },
          },
        ],
        partialFingerprints: {
          primaryLocationLineHash: computeFingerprint(report.file, d),
        },
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Tripwire',
            version: options.toolVersion,
            informationUri: options.informationUri ?? 'https://github.com/subbunomula/tripwire',
            rules: Array.from(ruleMap.values()),
          },
        },
        results,
      },
    ],
  };
}