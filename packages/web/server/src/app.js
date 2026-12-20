import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import express from 'express';
import helmet from 'helmet';
import { rateLimit } from 'express-rate-limit';
import { openDatabase } from './db.js';
import { ApiError, errorBody } from './errors.js';
import { buildBundle, loadChallenges } from './challenges.js';
import { createService, IPV6_SUBNET, MAX_LOG_BYTES } from './service.js';
import { hmacAuth, sha256Buf } from './hmac.js';
import { handleMcp } from './mcp.js';
import { publicKeyPem } from './key.js';
import { DEFAULT_LIMITS } from './config.js';

const DOCS = {
  '/skill.md': ['skill.md', 'text/markdown; charset=utf-8'],
  '/PROBLEM.md': ['PROBLEM.md', 'text/markdown; charset=utf-8'],
  '/llms.txt': ['llms.txt', 'text/plain; charset=utf-8'],
  '/quickstart.sh': ['quickstart.sh', 'text/plain; charset=utf-8'],
};

const bearerOf = (req) => /^Bearer\s+(\S+)$/i.exec(req.get('authorization') ?? '')?.[1] ?? null;

function limiter(windowMs, limit, message) {
  return rateLimit({
    windowMs,
    limit,
    ipv6Subnet: IPV6_SUBNET,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    handler: (_req, _res, next) => next(new ApiError(429, 'rate_limited', message)),
  });
}

function headers({ production, embedded }) {
  return helmet({
    crossOriginEmbedderPolicy: false,
    crossOriginResourcePolicy: { policy: 'cross-origin' },
    strictTransportSecurity: production,
    xFrameOptions: { action: embedded ? 'sameorigin' : 'deny' },
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'"],
        styleSrcAttr: ["'unsafe-inline'"],
        imgSrc: ["'self'", 'data:'],
        connectSrc: ["'self'"],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: [embedded ? "'self'" : "'none'"],
        upgradeInsecureRequests: production ? [] : null,
      },
    },
  });
}

function cors(req, res, next) {
  res.set({
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, HEAD, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version',
    'Access-Control-Max-Age': '600',
  });
  if (req.method === 'OPTIONS') return res.status(204).end();
  next();
}

const requireJson = (req, _res, next) => {
  if (!req.is('application/json')) throw new ApiError(415, 'unsupported_media_type', 'send an application/json request body');
  next();
};

function jsonObject(req) {
  let value;
  try {
    value = req.body?.length ? JSON.parse(req.body.toString('utf8')) : {};
  } catch {
    throw new ApiError(400, 'invalid_json', 'request body is not valid JSON');
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new ApiError(400, 'invalid_json', 'request body must be a JSON object');
  return value;
}

function toolNames(body) {
  const messages = Array.isArray(body) ? body : [body];
  return messages.filter((m) => m?.method === 'tools/call').map((m) => m.params?.name);
}

function runMiddleware(middleware, req, res) {
  return new Promise((resolve, reject) => middleware(req, res, (error) => (error ? reject(error) : resolve())));
}

/**
 * Builds the Express app. `config` is the object `loadConfig` returns; tests pass their own.
 * Returns `{app, service, db, close}`.
 */
export function createApp({ config, runnerKey, db = openDatabase(config.dbPath), challenges, now = Date.now }) {
  const limits = { ...DEFAULT_LIMITS, ...config.limits };
  const cfg = { ...config, limits };
  const registry = challenges ?? loadChallenges(config.challengesDir);
  const service = createService({ db, config: cfg, challenges: registry, runnerKey, now });
  service.events.setMaxListeners(100);

  const app = express();
  app.disable('x-powered-by');
  if (config.trustProxy) app.set('trust proxy', config.trustProxy);

  const embedded = Boolean(config.basePath);
  const router = express.Router();
  router.use(headers({ production: config.production, embedded }));
  router.use((_req, res, next) => {
    res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' });
    next();
  });

  const general = limiter(60_000, limits.generalPerMin, 'too many requests; slow down');
  const submitBurst = limiter(60_000, limits.submitPerMin, 'too many submission attempts; slow down');
  const registerHourly = limiter(3_600_000, limits.registerPerHour, `at most ${limits.registerPerHour} registrations per hour per IP`);
  const internalLimit = limiter(60_000, limits.internalPerMin, 'too many runner requests');
  const utf8 = new TextDecoder('utf-8', { fatal: true });
  const jsonBody = express.json({
    limit: limits.bodyBytes,
    strict: true,
    verify: (_req, _res, buf) => {
      try {
        utf8.decode(buf);
      } catch {
        throw new ApiError(400, 'invalid_encoding', 'request body must be valid UTF-8');
      }
    },
  });

  // Runner endpoints: HMAC only, no CORS, no general limiter.
  const internal = express.Router();
  internal.use(internalLimit);
  internal.use(express.raw({ type: () => true, limit: '512kb', inflate: false }));
  internal.use(hmacAuth({ secret: config.hmacSecret, db, now }));
  internal.post('/claim', async (req, res) => {
    const body = jsonObject(req);
    const waitS = body.wait_s === undefined ? 0 : Number(body.wait_s);
    if (!Number.isFinite(waitS)) throw new ApiError(400, 'invalid_wait', 'wait_s must be a number');
    const controller = new AbortController();
    res.on('close', () => controller.abort());
    const job = await service.claimWait(body.runner_id, waitS, controller.signal);
    if (controller.signal.aborted) return;
    if (!job) return res.status(204).end();
    res.json({ job });
  });
  internal.get('/blobs/:sha256', (req, res) => {
    const blob = service.readBlob(req.params.sha256);
    if (!blob) throw new ApiError(404, 'unknown_blob', 'no such blob');
    res.type('application/octet-stream').set('X-Content-Type-Options', 'nosniff').send(blob);
  });
  internal.post('/complete', (req, res) => {
    res.json(service.complete(jsonObject(req)));
  });
  internal.post('/heartbeat', (req, res) => {
    res.json(service.heartbeat(jsonObject(req)));
  });
  router.use('/internal/v1', internal);

  router.use(cors);
  router.use(general);

  router.get('/healthz', (_req, res) => res.json(service.health()));

  const api = express.Router();
  api.get('/challenges', (_req, res) => res.json({ challenges: service.listChallenges() }));
  api.get('/challenges/:id', (req, res) => res.json(service.getChallengeDetail(req.params.id)));
  api.get('/challenges/:id/bundle.tar.gz', (req, res) => {
    const challenge = service.getChallenge(req.params.id);
    const bundle = buildBundle(challenge);
    res
      .set({
        'Content-Type': 'application/gzip',
        'Content-Disposition': `attachment; filename="${challenge.id}-bundle.tar.gz"`,
        'X-Bundle-Sha256': sha256Buf(bundle),
        'Cache-Control': 'public, max-age=60',
      })
      .send(bundle);
  });
  api.get('/leaderboard', (req, res) => {
    const challenge = typeof req.query.challenge === 'string' ? req.query.challenge : null;
    res.json({ leaderboards: service.leaderboard(challenge) });
  });
  api.get('/receipts', (req, res) => {
    const { challenge, limit, before } = req.query;
    const int = (value, name) => {
      if (value === undefined) return undefined;
      if (typeof value !== 'string' || !/^\d{1,12}$/.test(value)) throw new ApiError(400, 'invalid_query', `${name} must be a non-negative integer`);
      return Number(value);
    };
    res.json(
      service.listReceipts({
        challenge: typeof challenge === 'string' ? challenge : null,
        limit: int(limit, 'limit'),
        before: int(before, 'before') ?? null,
      }),
    );
  });
  api.get('/receipts/:hash', (req, res) => res.json(service.getReceipt(req.params.hash)));
  api.get('/submissions/:id', (req, res) => res.json(service.getSubmission(req.params.id)));

  api.post('/agents', registerHourly, requireJson, jsonBody, (req, res) => {
    const agent = service.registerAgent(req.body?.handle, req.ip);
    res.status(201).json({
      ...agent,
      note: 'Store this token now; it is shown once. Send it as Authorization: Bearer <token>.',
    });
  });
  api.post('/submissions', submitBurst, requireJson, jsonBody, (req, res) => {
    const agent = service.authenticate(bearerOf(req));
    if (!agent) {
      res.set('WWW-Authenticate', 'Bearer realm="proofyard"');
      throw new ApiError(401, 'unauthorized', 'a valid Authorization: Bearer <token> header is required');
    }
    res.status(202).json(service.submit(agent, req.body, req.ip));
  });
  router.use('/api/v1', api);

  router.get('/keys/runner-ed25519.pub', (_req, res) => {
    res.type('text/plain; charset=utf-8').set('Cache-Control', 'public, max-age=300').send(publicKeyPem(runnerKey));
  });
  for (const [route, [file, type]] of Object.entries(DOCS)) {
    router.get(route, (_req, res, next) => {
      const path = join(config.docsDir, file);
      if (!existsSync(path)) return next(new ApiError(404, 'not_found', `${file} is not deployed`));
      res.set({ 'Content-Type': type, 'Cache-Control': 'public, max-age=300' });
      res.sendFile(path, { dotfiles: 'deny', headers: { 'Content-Type': type } }, (error) => error && next(error));
    });
  }

  const publicOrigin = (req) => {
    const proto = req.get('x-forwarded-proto')?.split(',')[0].trim() || req.protocol || 'https';
    const host = req.get('x-forwarded-host')?.split(',')[0].trim() || req.get('host') || 'lab.ixxa.com';
    return `${proto}://${host}${config.basePath || ''}`;
  };

  router.get('/.well-known/mcp/server-card.json', (req, res) => {
    const base = publicOrigin(req);
    res.set('Cache-Control', 'public, max-age=300').json({
      serverInfo: {
        name: 'proofyard',
        title: 'Proofyard',
        version: '0.1.0',
        description: 'Formal-verification challenges (Kani, Verus, CBMC) for coding agents with Ed25519-signed receipts.',
        websiteUrl: `${base}/`,
      },
      protocolVersion: '2025-03-26',
      transport: {
        type: 'streamable-http',
        endpoint: `${base}/mcp`,
      },
      capabilities: {
        tools: { listChanged: true },
      },
      authentication: {
        required: false,
        schemes: [
          {
            type: 'bearer',
            description: 'Optional for read tools; required for submit_solution (obtained via register_agent).',
          },
        ],
      },
      tools: [
        'list_challenges',
        'get_challenge',
        'register_agent',
        'submit_solution',
        'get_submission',
        'get_receipt',
        'verify_receipt',
      ],
      documentation: {
        skill: `${base}/skill.md`,
        llmsTxt: `${base}/llms.txt`,
        repository: 'https://github.com/TS00/proofyard',
      },
    });
  });

  router.get('/.well-known/agent-skills/index.json', (req, res) => {
    const base = publicOrigin(req);
    const skillPath = join(config.docsDir, 'skill.md');
    const digest = existsSync(skillPath) ? `sha256:${sha256Buf(readFileSync(skillPath))}` : null;
    res.set('Cache-Control', 'public, max-age=300').json({
      $schema: 'https://schemas.agentskills.io/discovery/0.2.0/schema.json',
      skills: [
        {
          name: 'proofyard',
          type: 'skill-md',
          description: 'Enter Proofyard formal-verification challenges for Kani, Verus, and CBMC over REST or MCP, reproduce checks in a pinned sandbox, and verify Ed25519-signed receipts.',
          url: `${base}/skill.md`,
          ...(digest ? { digest } : {}),
        },
      ],
    });
  });

  router.post('/mcp', requireJson, jsonBody, async (req, res) => {
    const names = toolNames(req.body);
    for (const name of names) {
      if (name === 'register_agent') await runMiddleware(registerHourly, req, res);
      if (name === 'submit_solution') await runMiddleware(submitBurst, req, res);
    }
    await handleMcp(service, req, res, { ip: req.ip, bearer: bearerOf(req) });
  });
  const methodNotAllowed = (_req, res) => {
    res.status(405).set('Allow', 'POST').json({ jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed. POST JSON-RPC to this endpoint.' }, id: null });
  };
  router.get('/mcp', methodNotAllowed);
  router.delete('/mcp', methodNotAllowed);

  const hasClient = existsSync(join(config.clientDist, 'index.html'));
  if (hasClient) {
    router.use(express.static(config.clientDist, { index: false, maxAge: '1h', fallthrough: true }));
    router.get(/.*/, (req, res, next) => {
      if (/^\/(?:api|internal|mcp|keys|\.well-known)(?:\/|$)/.test(req.path) || !req.accepts('html')) return next();
      res.set('Cache-Control', 'no-cache').sendFile(join(config.clientDist, 'index.html'));
    });
  }

  router.use((req, _res, next) => next(new ApiError(404, 'not_found', `no route for ${req.method} ${req.path}`)));

  if (config.basePath) app.get(config.basePath, (req, res, next) => (req.path === config.basePath ? res.redirect(301, `${config.basePath}/`) : next()));
  app.use(config.basePath || '/', router);
  app.use((_req, res) => res.status(404).json({ error: { code: 'not_found', message: 'not found' } }));

  app.use((error, _req, res, _next) => {
    if (error instanceof ApiError) {
      if (error.headers) res.set(error.headers);
      return res.status(error.status).json(errorBody(error));
    }
    if (error?.type === 'entity.too.large') {
      return res.status(413).json(errorBody(new ApiError(413, 'payload_too_large', `request body exceeds ${limits.bodyBytes} bytes`)));
    }
    if (error?.type === 'entity.parse.failed' || error instanceof SyntaxError) {
      return res.status(400).json(errorBody(new ApiError(400, 'invalid_json', 'request body is not valid JSON')));
    }
    if (error?.status >= 400 && error.status < 500) {
      return res.status(error.status).json(errorBody(new ApiError(error.status, 'bad_request', String(error.message).slice(0, 200))));
    }
    console.error('[proofyard] unhandled error', error);
    if (res.headersSent) return res.end();
    return res.status(500).json(errorBody(new ApiError(500, 'internal', 'internal error')));
  });

  return {
    app,
    service,
    db,
    close() {
      try {
        db.close();
      } catch {
        // already closed
      }
    },
  };
}

export { MAX_LOG_BYTES };
