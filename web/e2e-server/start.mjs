// Starts the real server for the tests in this folder, with a stand-in for Patchwork's connect
// API. Needs the test Postgres and `cargo build -p paccrypt-server --profile server` (CLAUDE.md).
import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const PORT = 4300;
const FAKE = 4301;
const MAIL = 4302;
const bin = process.env.PACCRYPT_BIN ?? '../target/server/paccrypt-server';
const data = mkdtempSync(join(tmpdir(), 'paccrypt-e2e-'));
const env = {
  ...process.env,
  DATABASE_URL: process.env.TEST_DATABASE_URL ?? 'postgres://postgres:test@127.0.0.1:55432/paccrypt',
  PACCRYPT_ORIGIN: `http://127.0.0.1:${PORT}`,
  PACCRYPT_LISTEN: `127.0.0.1:${PORT}`,
  // A fixed key for throwaway test data, so a restart can read what the last run stored.
  PACCRYPT_SECRET: 'BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc',
  PACCRYPT_DATA: data,
  PACCRYPT_WEB: './dist',
  // Each test sends its own X-Forwarded-For, so one test can't use up another's rate limits.
  PACCRYPT_TRUST_PROXY: '1',
  PATCHWORK_URL: `http://127.0.0.1:${FAKE}`,
};

// ---- Patchwork: whoever connects is the player named in POST /player, and says yes at once.
let player = 'pixelfox';
let codes = 0;
const body = (req) =>
  new Promise((done) => {
    let s = '';
    req.on('data', (c) => (s += c)).on('end', () => done(s ? JSON.parse(s) : {}));
  });
createServer(async (req, res) => {
  const b = await body(req);
  const say = (v, status = 200) =>
    res.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(v));
  if (req.url === '/player') return say({ player: (player = b.username) });
  if (req.url.endsWith('/connect/token')) return say({ token: b.deviceCode });
  if (req.url.endsWith('/connect'))
    return say({
      deviceCode: `${player}.${++codes}`,
      userCode: 'BCDF-2345',
      url: `${env.PATCHWORK_URL}/connect?code=BCDF-2345`,
      interval: 2,
      expiresIn: 600,
    });
  if (req.url.endsWith('/call')) {
    const username = req.headers.authorization.slice(7).split('.')[0];
    return say({ result: { signedIn: true, username, memberSince: '2025-06-02' } });
  }
  say({ ok: true });
}).listen(FAKE, '127.0.0.1');

// ---- a mail catcher: GET / lists what was sent
const mails = [];
createServer((_req, res) =>
  res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(mails)),
).listen(MAIL, '127.0.0.1');
const { createServer: tcp } = await import('node:net');
tcp((s) => {
  let text = '';
  let inData = false;
  s.on('error', () => undefined);
  s.write('220 test\r\n');
  s.on('data', (chunk) => {
    if (inData) {
      text += chunk;
      if (!text.endsWith('\r\n.\r\n')) return;
      mails.push(text);
      text = '';
      inData = false;
      return s.write('250 ok\r\n');
    }
    for (const line of String(chunk).split('\r\n').filter(Boolean)) {
      if (/^DATA/i.test(line)) {
        inData = true;
        s.write('354 go\r\n');
      } else if (/^QUIT/i.test(line)) s.end('221 bye\r\n');
      else s.write('250 ok\r\n');
    }
  });
}).listen(MAIL + 1, '127.0.0.1');

// ---- the server. GET / on the next port returns everything it keeps; POST runs the real command line, as the owner of a site would.
const child = spawn(bin, ['serve'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = '';
for (const out of [child.stdout, child.stderr])
  out.on('data', (d) => {
    log += d;
    process.stdout.write(d);
  });

/** Everything the server keeps: a dump of its database, its share files and what it logged. */
function kept() {
  const dump = (
    process.env.TEST_PG_DUMP ?? 'docker exec paccrypt-test-pg pg_dump -U postgres --data-only paccrypt'
  ).split(' ');
  const r = spawnSync(dump[0], dump.slice(1), { maxBuffer: 1 << 30 });
  if (r.status !== 0) throw new Error(`pg_dump: ${r.stderr}`);
  const files = readdirSync(data, { recursive: true, withFileTypes: true })
    .filter((f) => f.isFile())
    .map((f) => readFileSync(join(f.parentPath, f.name)));
  return Buffer.concat([r.stdout, ...files, Buffer.from(log)]);
}
createServer(async (req, res) => {
  if (req.method === 'GET') return res.end(kept());
  const { args } = await body(req);
  const r = spawnSync(bin, args, { env, encoding: 'utf8' });
  res
    .writeHead(200, { 'Content-Type': 'application/json' })
    .end(JSON.stringify([r.status, r.stdout, r.stderr]));
}).listen(MAIL + 2, '127.0.0.1');

const stop = () => {
  child.kill();
  rmSync(data, { recursive: true, force: true });
  process.exit();
};
process.on('SIGTERM', stop).on('SIGINT', stop);
child.on('exit', (code) => process.exit(code ?? 1));
