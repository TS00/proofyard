// One JSON object per line on stderr (journald keeps it). Never pass secrets in fields.

export function createLogger({ stream = process.stderr, now = () => new Date(), level = 'info' } = {}) {
  const order = { debug: 10, info: 20, warn: 30, error: 40 };
  const min = order[level] ?? 20;
  const emit = (lvl) => (msg, fields = {}) => {
    if (order[lvl] < min) return;
    stream.write(`${JSON.stringify({ ts: now().toISOString(), level: lvl, msg, ...fields })}\n`);
  };
  return { debug: emit('debug'), info: emit('info'), warn: emit('warn'), error: emit('error') };
}

export const silentLogger = { debug() {}, info() {}, warn() {}, error() {} };
