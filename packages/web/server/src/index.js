import { createApp } from './app.js';
import { loadConfig } from './config.js';
import { loadRunnerKey } from './key.js';

const config = loadConfig();
const runnerKey = loadRunnerKey(config);
const { app, service, close } = createApp({ config, runnerKey });

const server = app.listen(config.port, config.host, () => {
  console.log(`Proofyard listening on http://${config.host}:${config.port}${config.basePath || '/'} (data ${config.dataDir})`);
});
const reaper = setInterval(() => service.health(), 30_000);
reaper.unref();

function shutdown() {
  clearInterval(reaper);
  server.close(() => {
    close();
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10_000).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
