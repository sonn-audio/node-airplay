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

const FRAMES_PER_SECOND = 44_100;
/** How far ahead of what plays the audio is sent, and the same as frames. */
const LEAD_MS = 500;
const LEAD_FRAMES = (LEAD_MS * FRAMES_PER_SECOND) / 1000;
const PAUSE_SECONDS = 10;
const PAUSE_NS = BigInt(PAUSE_SECONDS) * 1_000_000_000n;
const PAUSE_FRAMES = PAUSE_SECONDS * FRAMES_PER_SECOND;
/**
 * Added to the frame in every sync packet, as Shairport Sync's timing math expects
 * (ANCHOR_FRAME_1_OFFSET in stream.ts).
 */
const SYNC_FRAME_OFFSET = 11_035;
const SYNC_PACKET_TYPE = 0xd7;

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

test('after a pause on PTP the audio rejoins the anchor line, one lead ahead of what plays now', async () => {
  const data = await listener();
  const control = await listener();
  const sockets = await RealtimeSender.bindSockets();
  let nowNs = 1_000_000_000_000n;
  const ptp = { now: () => nowNs, clockId: 1n } as unknown as PtpEngine;
  const sender = new RealtimeSender(
    {
      host: '127.0.0.1',
      dataPort: data.port,
      controlPort: control.port,
      audioKey: Buffer.alloc(32, 1),
      ptp,
      timing: 'ptp',
      leadMs: LEAD_MS,
    },
    sockets.data,
    sockets.control,
  );
  const pcm = Buffer.alloc(FRAMES_PER_PACKET * 4);
  try {
    sender.start();
    sender.sendPacket(pcm);
    sender.sendPacket(pcm);
    // Sent ahead of the line, as a running stream is: nothing to rejoin.
    strictEqual(sender.rejoinTimeline(), 0);
    strictEqual(sender.rtpPosition, 2 * FRAMES_PER_PACKET);

    // A pause: the line ran on, the RTP time did not. It jumps to where the line is, past the two packets sent.
    nowNs += PAUSE_NS;
    strictEqual(sender.rejoinTimeline(), PAUSE_FRAMES - 2 * FRAMES_PER_PACKET);
    strictEqual(sender.rtpPosition, PAUSE_FRAMES);

    // The next sync packet says the frame playing now is one lead behind the next packet.
    await settle();
    control.received.length = 0;
    sender.markDiscontinuity();
    sender.sendPacket(pcm);
    await settle();
    const sync = control.received.find((packet) => packet[1] === SYNC_PACKET_TYPE) as Buffer;
    strictEqual(sync.readUInt32BE(4) - SYNC_FRAME_OFFSET, PAUSE_FRAMES - LEAD_FRAMES);
    strictEqual((data.received[2] as Buffer).readUInt32BE(4), PAUSE_FRAMES);
  } finally {
    sender.stop();
    data.socket.close();
    control.socket.close();
  }
});

test('on the NTP lane the stream is the timeline, and a pause moves nothing', async () => {
  const sockets = await RealtimeSender.bindSockets();
  let nowNs = 1_000_000_000_000n;
  const ptp = { now: () => nowNs, clockId: 1n } as unknown as PtpEngine;
  const sender = new RealtimeSender(
    { host: '127.0.0.1', dataPort: 9, controlPort: 9, audioKey: Buffer.alloc(32, 1), ptp, timing: 'ntp', leadMs: LEAD_MS },
    sockets.data,
    sockets.control,
  );
  try {
    sender.start();
    nowNs += PAUSE_NS;
    strictEqual(sender.rejoinTimeline(), 0);
    strictEqual(sender.rtpPosition, 0);
  } finally {
    sender.stop();
  }
});
