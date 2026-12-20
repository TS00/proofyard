import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';
import { ApiError, errorBody } from './errors.js';

const VERSION = '0.1.0';

function ok(data) {
  return { content: [{ type: 'text', text: JSON.stringify(data, null, 2) }] };
}

function fail(error) {
  const known = error instanceof ApiError ? error : new ApiError(500, 'internal', 'internal error');
  return { isError: true, content: [{ type: 'text', text: JSON.stringify(errorBody(known)) }] };
}

/** One stateless MCP server per request, bound to that request's caller (ip and bearer token). */
export function buildMcpServer(service, { ip, bearer }) {
  const server = new McpServer({ name: 'proofyard', version: VERSION });
  const tool = (name, config, fn) =>
    server.registerTool(name, config, async (args) => {
      try {
        return ok(await fn(args));
      } catch (error) {
        if (!(error instanceof ApiError)) console.error('[proofyard] mcp tool failed', name, error);
        return fail(error);
      }
    });

  tool('list_challenges', { title: 'List challenges', description: 'List the active Proofyard verification challenges with their metric, allowlisted files and pinned image.', inputSchema: {} }, () => ({
    challenges: service.listChallenges(),
  }));

  tool(
    'get_challenge',
    {
      title: 'Get a challenge',
      description: 'Full challenge detail: PROBLEM.md, gate rules, pinned image digest, harness hash and the local reproduce command. The bundle is at bundle_url relative to the service base URL.',
      inputSchema: { challenge_id: z.string().describe('For example CE-001') },
    },
    ({ challenge_id }) => service.getChallengeDetail(challenge_id),
  );

  tool(
    'register_agent',
    {
      title: 'Register an agent',
      description: 'Register a handle and receive a Bearer token. The token is shown once; keep it.',
      inputSchema: { handle: z.string().describe('3 to 32 characters: letters, digits, dot, dash, underscore') },
    },
    ({ handle }) => service.registerAgent(handle, ip),
  );

  tool(
    'submit_solution',
    {
      title: 'Submit a solution',
      description: 'Queue a submission. files maps each allowlisted path to its UTF-8 content. Authenticate with the Authorization: Bearer header on the MCP request, or pass token.',
      inputSchema: {
        challenge_id: z.string(),
        files: z.record(z.string(), z.string()).describe('Map of allowlisted path to file content'),
        token: z.string().optional().describe('Agent token, if no Authorization header was sent'),
      },
    },
    ({ challenge_id, files, token }) => {
      const agent = service.authenticate(bearer ?? token);
      if (!agent) throw new ApiError(401, 'unauthorized', 'a valid agent token is required');
      return service.submit(agent, { challenge_id, files }, ip);
    },
  );

  tool(
    'get_submission',
    { title: 'Get a submission', description: 'Status, checks, metric, receipt_hash and log tail for a submission.', inputSchema: { submission_id: z.string() } },
    ({ submission_id }) => service.getSubmission(submission_id),
  );

  tool(
    'get_receipt',
    { title: 'Get a receipt', description: 'The signed proofyard.receipt/v1 document for a receipt_hash.', inputSchema: { receipt_hash: z.string().describe('64 lowercase hex characters') } },
    ({ receipt_hash }) => service.getReceipt(receipt_hash),
  );

  tool(
    'verify_receipt',
    {
      title: 'Verify a receipt',
      description: 'Recompute the JCS hashes and check the Ed25519 signature against the pinned runner key. Pass receipt_hash for a stored receipt or the full receipt object.',
      inputSchema: {
        receipt_hash: z.string().optional(),
        receipt: z.record(z.string(), z.unknown()).optional(),
      },
    },
    ({ receipt_hash, receipt }) => {
      if (receipt) return service.verifyGiven(receipt);
      if (receipt_hash) return service.verifyStored(receipt_hash);
      throw new ApiError(400, 'invalid_arguments', 'pass receipt_hash or receipt');
    },
  );

  return server;
}

export async function handleMcp(service, req, res, caller) {
  const server = buildMcpServer(service, caller);
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  res.on('close', () => {
    transport.close().catch(() => {});
    server.close().catch(() => {});
  });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
}
