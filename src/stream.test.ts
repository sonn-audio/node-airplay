import { deepStrictEqual, strictEqual } from 'node:assert/strict';
import { createSocket, type Socket } from 'node:dgram';
import { test } from 'node:test';
import { PtpEngine } from './ptp.js';
import type { RtspConnection } from './rtsp.js';
import { flush, FRAMES_PER_PACKET, RealtimeSender } from './stream.js';

/** A UDP socket on a free local port that keeps what it receives. */
async function listener(): Promise<{ socket: Socket; port: number; received: Buffer[] }> {
  const socket = createSocket('udp4');
  const received: Buffer[] = [];
  socket.on('message', (msg) => received.push(msg));
  await new Promise<void>((resolve) => socket.bind(0, '127.0.0.1', () => resolve()));
  return { socket, port: socket.address().port, received };
}

const settle = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 30));

test('after a flush the audio restarts as a fresh start, from the point the flush named', async () => {
  const data = await listener();
  const control = await listener();
  const sockets = await RealtimeSender.bindSockets();
  const sender = new RealtimeSender(
    {
      host: '127.0.0.1',
      dataPort: data.port,
      controlPort: control.port,
      audioKey: Buffer.alloc(32, 1),
      ptp: new PtpEngine({ clockId: 1n, peers: [] }),
      timing: 'ntp',
      leadMs: 500,
    },
    sockets.data,
    sockets.control,
  );
  const pcm = Buffer.alloc(FRAMES_PER_PACKET * 4);
  try {
    sender.start();
    sender.sendPacket(pcm);
    sender.sendPacket(pcm);
    await settle();
    const firstSeq = (data.received[0] as Buffer).readUInt16BE(2);

    const point = sender.flushPoint;
    deepStrictEqual(point, { seq: (firstSeq + 2) & 0xffff, rtptime: 2 * FRAMES_PER_PACKET });

    sender.markDiscontinuity();
    sender.sendPacket(pcm);
    sender.sendPacket(pcm);
    await settle();

    // Marker bit on the first packet of each run, and only there.
    deepStrictEqual(
      data.received.map((packet) => packet[1]),
      [0xe0, 0x60, 0xe0, 0x60],
    );
    const resumed = data.received[2] as Buffer;
    strictEqual(resumed.readUInt16BE(2), point.seq);
    strictEqual(resumed.readUInt32BE(4), point.rtptime);
    // A first sync packet at the start and again at the discontinuity.
    deepStrictEqual(
      control.received.filter((packet) => packet[0] === 0x90).length,
      2,
    );
  } finally {
    sender.stop();
    data.socket.close();
    control.socket.close();
  }
});

test('a flush names the next packet in RTP-Info', async () => {
  const requests: Array<{ method: string; uri?: string; headers?: Record<string, string> }> = [];
  const rtsp = {
    request: async (method: string, options: { uri?: string; headers?: Record<string, string> }) => {
      requests.push({ method, ...options });
      return { status: 200, reason: 'OK', headers: new Map(), body: Buffer.alloc(0) };
    },
  } as unknown as RtspConnection;

  await flush(rtsp, 'rtsp://10.0.0.2/1', { seq: 70_000, rtptime: 2 ** 32 + 5 });

  strictEqual(requests.length, 1);
  strictEqual(requests[0]?.method, 'FLUSH');
  strictEqual(requests[0]?.uri, 'rtsp://10.0.0.2/1');
  deepStrictEqual(requests[0]?.headers, { 'RTP-Info': `seq=${70_000 & 0xffff};rtptime=5` });
});
