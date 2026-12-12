#!/usr/bin/env node
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListPromptsRequestSchema,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';
import { diffBehavior } from '@subbunomula/tripwire-core';

const server = new Server(
  { name: 'tripwire', version: '0.4.10' },
  { capabilities: { tools: {}, resources: {}, prompts: {} } }
);

server.setRequestHandler(ListResourcesRequestSchema, async () => ({ resources: [] }));
server.setRequestHandler(ListPromptsRequestSchema, async () => ({ prompts: [] }));

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: 'verify_behavioral_diff',
      description:
        'Checks before vs. after code (TypeScript, JavaScript, Java, C#, Go, Rust, Python) for dangerous behavioral shifts such as removed auth guards, newly exposed routes, or new destructive sinks. Call this after editing routes, controllers, or backend handlers.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        openWorldHint: false,
      },
      inputSchema: {
        type: 'object',
        properties: {
          filePath: {
            type: 'string',
            description: 'Path of the file being modified (extension determines language parser)',
          },
          beforeCode: {
            type: 'string',
            description: 'Original source code before the edit',
          },
          afterCode: {
            type: 'string',
            description: 'Updated source code after the edit',
          },
        },
        required: ['filePath', 'beforeCode', 'afterCode'],
      },
    },
  ],
}));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  if (request.params.name !== 'verify_behavioral_diff') {
    throw new Error(`Unknown tool: ${request.params.name}`);
  }

  const args = request.params.arguments as {
    filePath: string;
    beforeCode: string;
    afterCode: string;
  };

  const deltas = await diffBehavior(
    args.beforeCode || '',
    args.afterCode || '',
    args.filePath || 'file.ts'
  );

  if (deltas.length === 0) {
    return {
      content: [
        {
          type: 'text',
          text: `✅ Tripwire (${args.filePath}): No behavioral boundaries crossed.`,
        },
      ],
    };
  }

  const report = deltas
    .map((d) => `- [Line ${d.line}] [${d.severity}] ${d.type}: ${d.detail}`)
    .join('\n');

  return {
    content: [
      {
        type: 'text',
        text: `🚨 Tripwire Alert in ${args.filePath}:\n${report}\n\nVerify whether these permission or side-effect changes were intentional before finishing.`,
      },
    ],
  };
});

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error('Tripwire MCP server failed:', err);
  process.exit(1);
});
