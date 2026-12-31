import { deepStrictEqual, strictEqual } from 'node:assert/strict';
import { createServer } from 'node:net';
import { test } from 'node:test';
import { parseBinaryPlist } from './bplist.js';
import { buildBinaryPlist } from './bplistWriter.js';
import { RtspConnection } from './rtsp.js';
import { createIdentity, setupSession, type SessionSetupResult } from './session.js';

interface Request {
  method: string;
  contentType: string;
  body: Buffer;
}

/** Run one session SETUP against a receiver that answers it with `answer`. */
async function runSetup(
  answer: { [key: string]: number },
  options: { timing?: 'ptp' | 'ntp'; peersStatus?: number } = {},
): Promise<{ result: SessionSetupResult; requests: Request[] }> {
  const requests: Request[] = [];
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
        const method = head.split(' ')[0] ?? '';
        requests.push({
          method,
          contentType: /content-type:\s*(\S+)/i.exec(head)?.[1] ?? '',
          body: Buffer.from(buffer.subarray(end + 4, end + 4 + length)),
        });
        buffer = buffer.subarray(end + 4 + length);
        const body = method === 'SETUP' ? buildBinaryPlist(answer) : Buffer.alloc(0);
        const status = method === 'SETPEERS' ? (options.peersStatus ?? 200) : 200;
        const cseq = /cseq:\s*(\d+)/i.exec(head)?.[1] ?? '';
        socket.write(`RTSP/1.0 ${status} X\r\nCSeq: ${cseq}\r\nContent-Length: ${body.length}\r\n\r\n`);
        socket.write(body);
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  const rtsp = new RtspConnection('127.0.0.1', typeof address === 'object' && address ? address.port : 0, '1');
  try {
    await rtsp.connect();
    const identity = createIdentity(Buffer.from('0102030405060708', 'hex'));
    const result = await setupSession(rtsp, 'rtsp://192.0.2.1/1', {
      identity,
      localAddress: '192.0.2.1',
      name: 'test',
      timelineClockId: identity.clockId,
      ...(options.timing ? { timing: options.timing, timingPort: 6002 } : {}),
    });
    return { result, requests };
  } finally {
    rtsp.close();
    server.close();
  }
}

test('a timingPort of 0 keeps the session on PTP, and the receiver is told who shares the clock', async () => {
  const { result, requests } = await runSetup({ eventPort: 7006, timingPort: 0 });
  strictEqual(result.wantsNtpTiming, false);
  deepStrictEqual(requests.map((request) => request.method), ['SETUP', 'SETPEERS']);
  strictEqual(requests[1]?.contentType, '/peer-list-changed');
  deepStrictEqual(parseBinaryPlist(requests[1]?.body ?? Buffer.alloc(0)), ['127.0.0.1', '192.0.2.1']);
});

test('a SETUP reply without a timingPort stays on PTP as well', async () => {
  const { result, requests } = await runSetup({ eventPort: 7006 });
  strictEqual(result.wantsNtpTiming, false);
  deepStrictEqual(requests.map((request) => request.method), ['SETUP', 'SETPEERS']);
});

test('a real timingPort asks for NTP, and no clock peers are sent', async () => {
  const { result, requests } = await runSetup({ eventPort: 7006, timingPort: 7008 });
  strictEqual(result.wantsNtpTiming, true);
  deepStrictEqual(requests.map((request) => request.method), ['SETUP']);
});

test('a session on the NTP lane has no clock peers', async () => {
  const { requests } = await runSetup({ eventPort: 7006, timingPort: 0 }, { timing: 'ntp' });
  deepStrictEqual(requests.map((request) => request.method), ['SETUP']);
});

test('a receiver that refuses the clock peers keeps its session', async () => {
  const { result } = await runSetup({ eventPort: 7006, timingPort: 0 }, { peersStatus: 501 });
  strictEqual(result.eventPort, 7006);
});
