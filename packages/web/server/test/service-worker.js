// Worker for service.test.js: opens its own connection to a file-backed database, like a second server process,
// waits for the start signal, then claims until the queue is empty or registers one shared handle.
import { parentPort, workerData } from 'node:worker_threads';
import { openDatabase } from '../src/db.js';
import { createService } from '../src/service.js';

const { dbPath, config, mode, runnerId, handle, start } = workerData;
const db = openDatabase(dbPath);
const service = createService({ db, config, challenges: new Map(), runnerKey: null });
const go = new Int32Array(start);
Atomics.wait(go, 0, 0);

const out = { claimed: [], registered: 0, taken: 0, other: [] };
if (mode === 'claim') {
  for (let job = service.claim(runnerId); job; job = service.claim(runnerId)) out.claimed.push(job.job_id);
} else {
  try {
    service.registerAgent(handle, '192.0.2.1');
    out.registered++;
  } catch (error) {
    if (error?.code === 'handle_taken') out.taken++;
    else out.other.push(String(error?.message ?? error));
  }
}
db.close();
parentPort.postMessage(out);
