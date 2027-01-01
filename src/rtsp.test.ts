import { deepStrictEqual, match, ok, rejects, strictEqual } from 'node:assert/strict';
import { createServer, type Server, type Socket } from 'node:net';
import { test } from 'node:test';
import { HapSession } from './hap.js';
import { RtspConnection } from './rtsp.js';

interface Received {
  method: string;
  cseq: string;
  socket: Socket;
}

/** A receiver that hands every request to the test, which decides when to answer. */
async function fakeReceiver(onRequest: (req: Received) => void): Promise<{ server: Server; port: number }> {
  const server = createServer((socket) => {
    let buffer = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      for (;;) {
        const end = buffer.indexOf('\r\n\r\n');
        if (end < 0) {
          return;
        }
        const head = buffer.subarray(0, end).toString('utf8');
        const length = Number(/content-length:\s*(\d+)/i.exec(head)?.[1] ?? '0');
        if (buffer.length < end + 4 + length) {
          return;
        }
        buffer = buffer.subarray(end + 4 + length);
        const method = head.split(' ')[0] ?? '';
        const cseq = /cseq:\s*(\d+)/i.exec(head)?.[1] ?? '';
        onRequest({ method, cseq, socket });
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  return { server, port: typeof address === 'object' && address ? address.port : 0 };
}

function reply(req: Received, options: { cseq?: string | null; body?: string } = {}): void {
  const body = options.body ?? req.method;
  const cseq = options.cseq === undefined ? req.cseq : options.cseq;
  const cseqLine = cseq === null ? '' : `CSeq: ${cseq}\r\n`;
  req.socket.write(`RTSP/1.0 200 OK\r\n${cseqLine}Content-Length: ${body.length}\r\n\r\n${body}`);
}

test('a response goes to the request with its CSeq, whatever order they come back in', async () => {
  const held: Received[] = [];
  const { server, port } = await fakeReceiver((req) => {
    held.push(req);
    if (held.length === 2) {
      reply(held[1] as Received);
      reply(held[0] as Received);
    }
  });
  const rtsp = new RtspConnection('127.0.0.1', port, '1');
  await rtsp.connect();
  const [first, second] = await Promise.all([rtsp.request('OPTIONS'), rtsp.request('SET_PARAMETER')]);
  strictEqual(first.body.toString(), 'OPTIONS');
  strictEqual(second.body.toString(), 'SET_PARAMETER');
  rtsp.close();
  server.close();
});

test('a late answer to a timed-out request is not handed to the next one', async () => {
  const held: Received[] = [];
  const { server, port } = await fakeReceiver((req) => held.push(req));
  const rtsp = new RtspConnection('127.0.0.1', port, '1');
  await rtsp.connect();
  await rejects(rtsp.request('SET_PARAMETER', { timeoutMs: 50 }), /timed out/);
  const next = rtsp.request('GET_PARAMETER');
  await new Promise((resolve) => setTimeout(resolve, 20));
  reply(held[0] as Received, { body: 'late' });
  reply(held[1] as Received, { body: 'mine' });
  strictEqual((await next).body.toString(), 'mine');
  rtsp.close();
  server.close();
});

test('a receiver that leaves CSeq out is answered in order', async () => {
  const { server, port } = await fakeReceiver((req) => reply(req, { cseq: null }));
  const rtsp = new RtspConnection('127.0.0.1', port, '1');
  await rtsp.connect();
  const answers = await Promise.all([rtsp.request('OPTIONS'), rtsp.request('ANNOUNCE')]);
  deepStrictEqual(
    answers.map((a) => a.body.toString()),
    ['OPTIONS', 'ANNOUNCE'],
  );
  rtsp.close();
  server.close();
});

test('one at a time: the next request goes out only once the last is answered', async () => {
  const seen: Received[] = [];
  const { server, port } = await fakeReceiver((req) => seen.push(req));
  const rtsp = new RtspConnection('127.0.0.1', port, '1', undefined, { oneAtATime: true });
  await rtsp.connect();
  const first = rtsp.request('SET_PARAMETER', { replaces: 'metadata' });
  const second = rtsp.request('SET_PARAMETER', { replaces: 'volume' });
  await new Promise((resolve) => setTimeout(resolve, 30));
  strictEqual(seen.length, 1);
  reply(seen[0] as Received, { body: 'one' });
  strictEqual((await first).body.toString(), 'one');
  await new Promise((resolve) => setTimeout(resolve, 30));
  strictEqual(seen.length, 2);
  reply(seen[1] as Received, { body: 'two' });
  strictEqual((await second).body.toString(), 'two');
  rtsp.close();
  server.close();
});

test('one at a time: a waiting request of the same kind is replaced, and volume jumps the line', async () => {
  const seen: Received[] = [];
  const { server, port } = await fakeReceiver((req) => {
    seen.push(req);
    reply(req, { body: String(seen.length) });
  });
  const rtsp = new RtspConnection('127.0.0.1', port, '1', undefined, { oneAtATime: true });
  await rtsp.connect();
  const out = rtsp.request('OPTIONS');
  const staleMeta = rtsp.request('SET_PARAMETER', { replaces: 'metadata' });
  const meta = rtsp.request('SET_PARAMETER', { replaces: 'metadata' });
  const volume = rtsp.request('SET_PARAMETER', { replaces: 'volume', urgent: true });
  await rejects(staleMeta, /superseded/);
  strictEqual((await out).body.toString(), '1');
  strictEqual((await volume).body.toString(), '2');
  strictEqual((await meta).body.toString(), '3');
  rtsp.close();
  server.close();
});

test('one at a time: a request that times out lets the next one go', async () => {
  const seen: Received[] = [];
  const { server, port } = await fakeReceiver((req) => {
    seen.push(req);
    if (seen.length > 1) {
      reply(req);
    }
  });
  const rtsp = new RtspConnection('127.0.0.1', port, '1', undefined, { oneAtATime: true });
  await rtsp.connect();
  const stuck = rtsp.request('SET_PARAMETER', { timeoutMs: 50 });
  const next = rtsp.request('GET_PARAMETER');
  await rejects(stuck, /timed out/);
  strictEqual((await next).body.toString(), 'GET_PARAMETER');
  rtsp.close();
  server.close();
});

test('requests still go out at once where one-at-a-time is off', async () => {
  const seen: Received[] = [];
  const { server, port } = await fakeReceiver((req) => seen.push(req));
  const rtsp = new RtspConnection('127.0.0.1', port, '1');
  await rtsp.connect();
  const a = rtsp.request('POST');
  const b = rtsp.request('SET_PARAMETER');
  await new Promise((resolve) => setTimeout(resolve, 30));
  strictEqual(seen.length, 2);
  seen.forEach((req) => reply(req));
  await Promise.all([a, b]);
  rtsp.close();
  server.close();
});

test('an encrypted channel that falls out of step ends the connection at once, not the process', async () => {
  const toReceiver = Buffer.alloc(32, 1);
  const toSender = Buffer.alloc(32, 2);
  const secret = Buffer.alloc(32, 3);
  const sender = new HapSession(toReceiver, toSender, secret);
  const receiver = new HapSession(toSender, toReceiver, secret);
  let requests = 0;
  const server = createServer((socket) => {
    socket.on('data', (chunk) => {
      receiver.decrypt(chunk);
      requests += 1;
      if (requests === 1) {
        socket.write(receiver.encrypt(Buffer.from('RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: 0\r\n\r\n')));
      } else {
        // What Shairport Sync writes for a request it cannot parse, encryption or not.
        socket.write('RTSP/1.0 400 Bad Request\r\nServer: AirTunes/105.1\r\n\r\n');
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;
  let closedWith = '';
  const rtsp = new RtspConnection('127.0.0.1', port, '1', (reason) => {
    closedWith = reason;
  });
  await rtsp.connect();
  rtsp.enableEncryption(sender);
  strictEqual((await rtsp.request('POST')).status, 200);

  const started = Date.now();
  await rejects(rtsp.request('SET_PARAMETER'), /out of step/);
  ok(Date.now() - started < 1000, 'the request fails at once rather than timing out');
  await new Promise((resolve) => setTimeout(resolve, 20));
  match(closedWith, /control channel could not be read/);
  server.close();
});
