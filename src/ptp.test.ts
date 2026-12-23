import { deepStrictEqual, strictEqual } from 'node:assert/strict';
import { test } from 'node:test';
import { PtpEngine } from './ptp.js';

type Sent = { type: number; seq: number; port: number; to: string };

/** An engine whose sockets only record: 319/320 are privileged where the tests run. */
function engineWith(peers: string[]): { engine: PtpEngine; sent: Sent[]; log: string[] } {
  const log: string[] = [];
  const engine = new PtpEngine({ clockId: 1n, peers, onLog: (message) => log.push(message) });
  const sent: Sent[] = [];
  const socket = {
    send: (buf: Buffer, port: number, to: string) =>
      sent.push({ type: buf.readUInt8(0) & 0x0f, seq: buf.readUInt16BE(30), port, to }),
  };
  Object.assign(engine, { eventSocket: socket, generalSocket: socket });
  return { engine, sent, log };
}

test('a peer is given the whole clock at once, and only that peer', () => {
  const { engine, sent } = engineWith(['10.0.0.1']);
  engine.addPeer('10.0.0.2');

  engine.syncPeer('10.0.0.2');

  deepStrictEqual(sent, [
    { type: 0xb, seq: 0, port: 320, to: '10.0.0.2' }, // Announce
    { type: 0x0, seq: 0, port: 319, to: '10.0.0.2' }, // Sync
    { type: 0x8, seq: 0, port: 320, to: '10.0.0.2' }, // Follow_Up
    { type: 0xc, seq: 0, port: 320, to: '10.0.0.2' }, // Signaling
  ]);
});

test('the numbers go on after it, so the next tick is no duplicate', () => {
  const { engine, sent } = engineWith(['10.0.0.1']);

  engine.syncPeer('10.0.0.1');
  engine.syncPeer('10.0.0.1');

  deepStrictEqual(sent.map((packet) => packet.seq), [0, 0, 0, 0, 1, 1, 1, 1]);
});

test('an address that is not a peer is sent nothing', () => {
  const { engine, sent } = engineWith(['10.0.0.1']);
  engine.syncPeer('10.0.0.9');
  strictEqual(sent.length, 0);
});

test('a send that throws is logged, not passed on to the session', () => {
  const { engine, log } = engineWith(['10.0.0.1']);
  Object.assign(engine, {
    generalSocket: {
      send: () => {
        throw new Error('not running');
      },
    },
  });
  engine.syncPeer('10.0.0.1');
  deepStrictEqual(log, ['ptp send failed: not running']);
});
