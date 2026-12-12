/**
 * The sender's remote-control endpoint (DACP): how a receiver tells the sender
 * about changes made on the receiver itself, such as its volume knob, its
 * remote or its own app.
 *
 * The sender names the endpoint in its RTSP requests (`DACP-ID`, and an
 * `Active-Remote` token per stream) and publishes it as an `_dacp._tcp` service
 * called `iTunes_Ctrl_<DACP-ID>`. The receiver finds it there and calls back
 * over plain HTTP:
 *
 *     GET /ctrl-int/1/setproperty?dmcp.device-volume=-12.500000
 *     Active-Remote: 1986535575
 *
 * The token is the only credential. A request without a token we handed out is
 * answered and otherwise ignored.
 *
 * One server serves every stream: each stream gets its own token, and the
 * token says which stream a request is about. Publishing the service is left
 * to the caller, like the receiver's advertisement: see {@link
 * DacpServer.advertisement}.
 */

import { randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { dbToVolume } from './stream.js';

/** What a receiver asked for. */
export type DacpCommand =
  /**
   * `dmcp.device-volume`: the receiver's own level changed. `db` is as sent,
   * -30 to 0 with -144 for mute; `volume` is the same on 0-100.
   */
  | { type: 'volume'; db: number; volume: number }
  /** A transport key on the receiver or its remote. */
  | { type: 'transport'; command: DacpTransportCommand }
  /** Anything else, for logging. */
  | { type: 'other'; command: string };

export type DacpTransportCommand =
  | 'play'
  | 'pause'
  | 'playpause'
  | 'stop'
  | 'next'
  | 'previous'
  | 'volumeup'
  | 'volumedown'
  | 'mutetoggle';

/** The verbs as they arrive, onto the names above. */
const TRANSPORT_VERBS: Record<string, DacpTransportCommand> = {
  play: 'play',
  pause: 'pause',
  playpause: 'playpause',
  stop: 'stop',
  nextitem: 'next',
  previtem: 'previous',
  beginff: 'next',
  beginrew: 'previous',
  volumeup: 'volumeup',
  volumedown: 'volumedown',
  mutetoggle: 'mutetoggle',
};

export interface DacpServerOptions {
  /**
   * The DACP-ID: 16 hex digits. Keep it stable across restarts if you can: it
   * names the published service, and a receiver may hold on to it.
   */
  id?: string;
  /** Port to listen on; any free one when left out. */
  port?: number;
  onLog?: (message: string) => void;
}

/** What to publish so receivers can find the server. */
export interface DacpAdvertisement {
  /** Instance name: `iTunes_Ctrl_<DACP-ID>`. */
  name: string;
  /** Service type without underscores: `dacp`, over tcp. */
  type: 'dacp';
  port: number;
  txt: Record<string, string>;
}

/** The identity one stream sends, and how to stop listening for it. */
export interface DacpRemote {
  /** For the `DACP-ID` header. */
  dacpId: string;
  /** For the `Active-Remote` header. */
  activeRemote: string;
  /** Headers to send on every request of the stream's RTSP connection. */
  headers: Record<string, string>;
  release(): void;
}

export class DacpServer {
  public readonly id: string;
  private server: Server | null = null;
  private listeningPort = 0;
  private readonly remotes = new Map<string, (command: DacpCommand) => void>();

  constructor(private readonly options: DacpServerOptions = {}) {
    const id = options.id?.trim().toUpperCase();
    if (id !== undefined && !/^[0-9A-F]{16}$/.test(id)) {
      throw new Error('a DACP-ID is 16 hex digits');
    }
    this.id = id ?? randomBytes(8).toString('hex').toUpperCase();
  }

  /** The port it listens on; 0 until started. */
  public get port(): number {
    return this.listeningPort;
  }

  /** Start listening. Returns the port. */
  public async start(): Promise<number> {
    if (this.server) {
      return this.listeningPort;
    }
    const server = createServer((req, res) => this.handle(req, res));
    // Receivers hold the connection open between calls; nothing here needs it
    // closed sooner.
    server.keepAliveTimeout = 60_000;
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(this.options.port ?? 0, () => {
        server.removeListener('error', reject);
        resolve();
      });
    });
    const address = server.address();
    this.listeningPort = typeof address === 'object' && address ? address.port : 0;
    this.server = server;
    return this.listeningPort;
  }

  public stop(): void {
    this.server?.close();
    this.server?.closeAllConnections?.();
    this.server = null;
    this.listeningPort = 0;
  }

  /** The `_dacp._tcp` service to publish, with the fields iTunes publishes. */
  public get advertisement(): DacpAdvertisement {
    return {
      name: `iTunes_Ctrl_${this.id}`,
      type: 'dacp',
      port: this.listeningPort,
      txt: { txtvers: '1', Ver: '131073', DbId: this.id, OSsi: '0x1F5' },
    };
  }

  /**
   * A token for one stream. Send its {@link DacpRemote.headers} on the
   * stream's requests; what the receiver asks for under it goes to `onCommand`.
   */
  public createRemote(onCommand: (command: DacpCommand) => void): DacpRemote {
    let token: string;
    do {
      token = String(randomBytes(4).readUInt32BE(0));
    } while (this.remotes.has(token));
    this.remotes.set(token, onCommand);
    return {
      dacpId: this.id,
      activeRemote: token,
      headers: { 'DACP-ID': this.id, 'Active-Remote': token },
      release: () => {
        this.remotes.delete(token);
      },
    };
  }

  private handle(req: IncomingMessage, res: ServerResponse): void {
    // 204 to everything, known or not: a receiver that gets an error back may
    // keep retrying the same call.
    res.writeHead(204, { 'DAAP-Server': 'iTunes/12.12 (Macintosh)', 'Content-Length': '0' });
    res.end();

    const token = headerValue(req.headers['active-remote']);
    const command = parseDacpRequest(req.url ?? '');
    const onCommand = token ? this.remotes.get(token) : undefined;
    this.options.onLog?.(
      `DACP ${req.method ?? 'GET'} ${req.url ?? ''} from ${req.socket.remoteAddress ?? '?'}` +
        (onCommand ? '' : token ? ' (token not ours)' : ' (no token)'),
    );
    if (!onCommand || !command) {
      return;
    }
    try {
      onCommand(command);
    } catch (err) {
      this.options.onLog?.(`DACP handler failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
}

function headerValue(value: string | string[] | undefined): string | undefined {
  const first = Array.isArray(value) ? value[0] : value;
  return first?.trim() || undefined;
}

/**
 * Read a `/ctrl-int/1/<verb>` request. Null for one that is not under
 * `/ctrl-int/1/` at all, such as `/login` or `/server-info`.
 */
export function parseDacpRequest(url: string): DacpCommand | null {
  const match = /^\/ctrl-int\/1\/([^?]+)(?:\?(.*))?$/.exec(url);
  if (!match) {
    return null;
  }
  // `discrete-pause` and `discrete-play` say which way to go where `playpause`
  // leaves it to the sender; a receiver that knows its own state sends those.
  const verb = (match[1] ?? '').toLowerCase().replace(/^discrete-/, '');
  const query = new URLSearchParams(match[2] ?? '');

  if (verb === 'setproperty') {
    const raw = query.get('dmcp.device-volume');
    if (raw !== null) {
      const db = Number(raw);
      if (Number.isFinite(db)) {
        return { type: 'volume', db, volume: dbToVolume(db) };
      }
    }
    return { type: 'other', command: `setproperty?${match[2] ?? ''}` };
  }
  const transport = TRANSPORT_VERBS[verb];
  if (transport) {
    return { type: 'transport', command: transport };
  }
  return { type: 'other', command: match[2] ? `${verb}?${match[2]}` : verb };
}
