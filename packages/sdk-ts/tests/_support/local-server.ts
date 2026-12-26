// A local HTTP server whose every answer is scripted by the test: it can stay
// silent, send a body in pieces, or never finish one.

import http from 'node:http';
import type { AddressInfo } from 'node:net';

export interface LocalServer {
  readonly url: string;
  /** Paths of the requests received so far, in order. */
  readonly requests: string[];
  close(): Promise<void>;
}

export type Handler = (req: http.IncomingMessage, res: http.ServerResponse) => void;

export async function startServer(handler: Handler): Promise<LocalServer> {
  const requests: string[] = [];
  const server = http.createServer((req, res) => {
    requests.push(req.url ?? '');
    handler(req, res);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

/** Accepts the request and never answers. */
export const silent: Handler = () => undefined;

/**
 * Sends `pieces` pieces of `pieceBytes` bytes, one every `everyMs`, and ends
 * the answer after the last one unless `finish` is false.
 */
export function drip(options: {
  readonly pieces: number;
  readonly pieceBytes: number;
  readonly everyMs: number;
  readonly finish?: boolean;
  readonly fill?: number;
}): Handler {
  return (_req, res) => {
    res.writeHead(200, { 'content-type': 'application/octet-stream' });
    const piece = Buffer.alloc(options.pieceBytes, options.fill ?? 0x61);
    let sent = 0;
    const timer = setInterval(() => {
      if (res.destroyed) {
        clearInterval(timer);
        return;
      }
      if (sent < options.pieces) {
        res.write(piece);
        sent += 1;
        return;
      }
      clearInterval(timer);
      if (options.finish !== false) res.end();
    }, options.everyMs);
    res.on('close', () => clearInterval(timer));
  };
}

/** Sends one byte every `everyMs` and never stops. */
export function endlessBytes(everyMs: number): Handler {
  return drip({ pieces: Number.MAX_SAFE_INTEGER, pieceBytes: 1, everyMs });
}

/**
 * Announces a body of `declared` bytes, sends `bytes` of it, and drops the
 * connection.
 */
export function breakOffAfter(bytes: number, declared: number = bytes * 4): Handler {
  return (_req, res) => {
    res.writeHead(200, {
      'content-type': 'application/octet-stream',
      'content-length': String(declared),
    });
    // The pause lets the bytes reach the client before the connection goes.
    res.write(Buffer.alloc(bytes, 0x61), () => setTimeout(() => res.destroy(), 30));
  };
}
