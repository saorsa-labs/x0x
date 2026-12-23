// Drives one example app's inline script with fake timers, fetch and sockets.
// Usage: node example_apps_push.js <app.html>
const fs = require('node:fs'), vm = require('node:vm'), path = require('node:path');
const assert = require('node:assert/strict');

const file = process.argv[2];
const app = path.basename(file, '.html');
const source = fs.readFileSync(file, 'utf8').match(/<script>([\s\S]*)<\/script>/)[1];

let now = 0, nextTimer = 1;
const timers = new Map(), sockets = [], eventSources = [];
let reads = [];

const element = () => new Proxy(function () {}, {
  get: (t, k) => k in t ? t[k] : (k === Symbol.toPrimitive ? () => '' : element()),
  set: (t, k, v) => { t[k] = v; return true; },
  apply: () => element(),
});
const elements = new Map();
class Socket {
  constructor(url) { this.url = url; this.readyState = 1; this.sent = []; sockets.push(this); }
  send(data) { this.sent.push(data); }
  push(frame) { this.onmessage({ data: JSON.stringify(frame) }); }
  close() { if (this.readyState === 3) return; this.readyState = 3; if (this.onclose) this.onclose({}); }
}
class Source extends EventTarget {
  constructor(url) { super(); this.url = url; this.closed = false; eventSources.push(this); }
  close() { this.closed = true; }
}
const bodies = {
  '/health': { ok: true, status: 'healthy' },
  '/agent': { agent_id: 'aa' },
  '/task-lists': { ok: true, id: 'list-1', task_lists: [] },
  '/files/transfers': { transfers: [] },
};
const ctx = vm.createContext({
  console, URLSearchParams, Uint8Array, AbortSignal,
  crypto: { getRandomValues: b => b },
  btoa, atob,
  location: { search: '?token=durable-token', hash: '#abcdef01' },
  localStorage: { getItem: () => null, setItem() {} },
  navigator: { clipboard: { writeText: async () => {} } },
  document: {
    getElementById: id => { if (!elements.has(id)) elements.set(id, element()); return elements.get(id); },
    createElement: element,
  },
  setTimeout: (fn, ms) => { timers.set(nextTimer, { fn, at: now + (ms || 0) }); return nextTimer++; },
  clearTimeout: id => timers.delete(id),
  setInterval: () => 0,
  WebSocket: Socket, EventSource: Source,
  fetch: async (url, opts = {}) => {
    const route = new URL(url).pathname;
    if (route === '/auth/session') return { ok: true, json: async () => ({ session_token: 'session' }) };
    if (!opts.method || opts.method === 'GET') reads.push(route);
    const body = bodies[route] || { ok: true };
    return { ok: true, json: async () => body, text: async () => JSON.stringify(body) };
  },
});
ctx.window = ctx;

const flush = async () => { for (let i = 0; i < 50; i++) await Promise.resolve(); };
async function advance(ms) {
  const end = now + ms;
  await flush();
  for (;;) {
    const due = [...timers].filter(([, t]) => t.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
    if (!due) break;
    timers.delete(due[0]);
    now = due[1].at;
    due[1].fn();
    await flush();
  }
  now = end;
}
const taken = () => { const r = [...new Set(reads)].sort(); reads = []; return r; };

const TASKS = '/task-lists/list-1/tasks';
const APPS = {
  'x0x-drop': {
    state: ['/agents/discovered', '/files/transfers'],
    events: [
      [{ type: 'file:offer', data: {} }, ['/files/transfers']],
      [{ type: 'presence.online', data: {} }, ['/agents/discovered']],
      [{ type: 'kv:changed', data: {} }, []],
    ],
  },
  'x0x-board': {
    setup: () => ctx.openBoard('list-1', 'Board'),
    state: [TASKS],
    events: [
      [{ type: 'task:changed', data: { list_id: 'list-1' } }, [TASKS]],
      [{ type: 'task:changed', data: { list_id: null, lagged: true } }, [TASKS]],
      [{ type: 'task:changed', data: { list_id: 'other' } }, []],
    ],
  },
  'x0x-network': {
    state: ['/agents/discovered', '/contacts', '/health', '/network/status', '/peers'],
    events: [
      [{ type: 'presence.offline', data: {} }, ['/agents/discovered', '/contacts']],
      [{ type: 'system.network_resume', data: {} }, ['/agent', '/health', '/network/status']],
      [{ type: 'file:offer', data: {} }, []],
    ],
  },
  'x0x-swarm': {
    ready: sock => sock.push({ type: 'subscribed', topics: [] }),
    state: ['/agents/discovered', TASKS],
    events: [
      [{ type: 'task:changed', data: { list_id: 'list-1' } }, [TASKS]],
      [{ type: 'task:changed', data: { list_id: 'other' } }, []],
      [{ type: 'presence.online', data: {} }, ['/agents/discovered']],
    ],
  },
};

(async () => {
  const spec = APPS[app];
  const holdsState = got => spec.state.every(route => got.includes(route));
  const connect = async sock => {
    sock.push({ type: 'connected', agent_id: 'aa' });
    if (spec.ready) spec.ready(sock);
    await advance(300);
  };

  vm.runInContext(source, ctx);
  await flush();
  assert.equal(sockets.length, 1, 'opens one socket');
  assert(sockets[0].url.endsWith('/ws?token=session'), 'only the session token is in a URL');
  if (spec.setup) spec.setup();
  await connect(sockets[0]);
  let got = taken();
  assert(holdsState(got), `connect reads the state, got ${got}`);

  await advance(600000);
  assert.deepEqual(taken(), [], 'no request without an event');

  for (const [frame, routes] of spec.events) {
    sockets[0].push(frame);
    sockets[0].push(frame);
    await advance(300);
    assert.deepEqual(taken(), routes, JSON.stringify(frame));
  }

  sockets[0].push({ type: 'resync', stream: 'broadcast' });
  await advance(300);
  got = taken();
  assert(holdsState(got), `resync reads the state again, got ${got}`);

  if (app === 'x0x-network') {
    assert.equal(eventSources.length, 1);
    eventSources[0].dispatchEvent(new Event('peer-lifecycle'));
    await advance(300);
    assert(taken().includes('/peers'), 'a connection change reads /peers');
  }

  // A daemon that stays away: the retry delay grows to 30 s and stops there.
  const gaps = [];
  for (let i = 0; i < 7; i++) {
    const count = sockets.length, closedAt = now;
    sockets[count - 1].close();
    while (sockets.length === count) await advance(500);
    gaps.push(now - closedAt);
  }
  assert.deepEqual(gaps, [1000, 2000, 4000, 8000, 16000, 30000, 30000]);
  for (const source of eventSources) assert(source.closed, 'the old peer stream is closed');
  taken();
  await connect(sockets.at(-1));
  got = taken();
  assert(holdsState(got), `reconnect reads the state again, got ${got}`);

  if (app === 'x0x-swarm') {
    const count = sockets.length;
    ctx.document.getElementById('joinInput').value = 'abcd';
    ctx.document.getElementById('joinBtn').onclick();
    await advance(120000);
    assert.equal(sockets.length, count + 1, 'joining replaces the socket once');
  }
})().catch(e => { console.error(e); process.exit(1); });
