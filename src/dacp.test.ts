import { deepStrictEqual, strictEqual } from 'node:assert/strict';
import { request } from 'node:http';
import { test } from 'node:test';
import { DacpServer, parseDacpRequest, type DacpCommand } from './dacp.js';
import { dbToVolume, volumeToDb } from './stream.js';

// --- volume -----------------------------------------------------------------

test('a dB level comes back as the percentage it was sent as', () => {
  for (const volume of [0, 1, 10, 33, 50, 99, 100]) {
    strictEqual(dbToVolume(volumeToDb(volume)), volume);
  }
  strictEqual(dbToVolume(-144), 0);
  strictEqual(dbToVolume(-40), 0);
  strictEqual(dbToVolume(3), 100);
  strictEqual(dbToVolume(Number.NaN), 0);
});

// --- DACP -------------------------------------------------------------------

test('a DACP request reads as volume, transport or other', () => {
  deepStrictEqual(parseDacpRequest('/ctrl-int/1/setproperty?dmcp.device-volume=-15.000000'), {
    type: 'volume',
    db: -15,
    volume: 50,
  });
  deepStrictEqual(parseDacpRequest('/ctrl-int/1/setproperty?dmcp.device-volume=-144.000000'), {
    type: 'volume',
    db: -144,
    volume: 0,
  });
  deepStrictEqual(parseDacpRequest('/ctrl-int/1/nextitem'), { type: 'transport', command: 'next' });
  deepStrictEqual(parseDacpRequest('/ctrl-int/1/playpause'), { type: 'transport', command: 'playpause' });
  // What a BeoSound Shape sends for its play/pause key.
  deepStrictEqual(parseDacpRequest('/ctrl-int/1/discrete-pause'), { type: 'transport', command: 'pause' });
  deepStrictEqual(parseDacpRequest('/ctrl-int/1/discrete-play'), { type: 'transport', command: 'play' });
  deepStrictEqual(parseDacpRequest('/ctrl-int/1/setproperty?dmcp.volume=40'), {
    type: 'other',
    command: 'setproperty?dmcp.volume=40',
  });
  strictEqual(parseDacpRequest('/server-info'), null);
});

function get(port: number, path: string, activeRemote?: string): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = request(
      { host: '127.0.0.1', port, path, headers: activeRemote ? { 'Active-Remote': activeRemote } : {} },
      (res) => {
        res.resume();
        res.on('end', () => resolve(res.statusCode ?? 0));
      },
    );
    req.on('error', reject);
    req.end();
  });
}

test('the DACP server hands a request to the stream whose token it carries', async () => {
  const server = new DacpServer({ id: '0123456789abcdef' });
  const port = await server.start();
  try {
    strictEqual(server.id, '0123456789ABCDEF');
    strictEqual(server.advertisement.name, 'iTunes_Ctrl_0123456789ABCDEF');
    strictEqual(server.advertisement.port, port);

    const kitchen: DacpCommand[] = [];
    const office: DacpCommand[] = [];
    const a = server.createRemote((command) => kitchen.push(command));
    const b = server.createRemote((command) => office.push(command));
    deepStrictEqual(a.headers, { 'DACP-ID': '0123456789ABCDEF', 'Active-Remote': a.activeRemote });

    strictEqual(await get(port, '/ctrl-int/1/setproperty?dmcp.device-volume=-6.000000', a.activeRemote), 204);
    strictEqual(await get(port, '/ctrl-int/1/pause', b.activeRemote), 204);
    // Neither a stranger's token nor none at all reaches a stream, and both are answered.
    strictEqual(await get(port, '/ctrl-int/1/pause', '42'), 204);
    strictEqual(await get(port, '/ctrl-int/1/pause'), 204);

    deepStrictEqual(kitchen, [{ type: 'volume', db: -6, volume: 80 }]);
    deepStrictEqual(office, [{ type: 'transport', command: 'pause' }]);

    a.release();
    strictEqual(await get(port, '/ctrl-int/1/setproperty?dmcp.device-volume=0', a.activeRemote), 204);
    strictEqual(kitchen.length, 1);
  } finally {
    server.stop();
  }
});
