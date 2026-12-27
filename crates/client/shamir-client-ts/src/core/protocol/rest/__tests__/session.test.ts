/**
 * `RestSession` over a fake connection and `fetch`: one fresh nonce per
 * request, the typed refusals, and a lost reply that is never resent.
 */

import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { describe, expect, it } from 'vitest';

import { RestSession, type RestSessionHost } from '../session.js';
import type { RestFetch } from '../client.js';
import { RequestChannel, type ChannelSession } from '../../../client/api/channel.js';
import type { SubscriptionRouter } from '../../../client/subscription-router.js';
import { MacHolderSigner } from '../../../../session-wire/credential.js';
import { DictionaryCache } from '../../../support/dictionary/dictionary-cache.js';
import { encodeDbResponse } from '../../../support/wire-dict/root/response.js';
import { decodeDbReply } from '../../../support/wire-dict/adapters/impl/c4d/bridge/db-bridge.js';
import type { WsFramer } from '../../framing.js';
import type { Platform } from '../../../support/platform.js';
import {
  QueryVersionIncompatibleError,
  RestConfigError,
  RestNotSentError,
  RestUnknownOutcomeError,
  ShamirDbError,
} from '../../../support/errors.js';

const PLATFORM = {
  hmacSha256: (key: Uint8Array, data: Uint8Array) => createHmac('sha256', key).update(data).digest(),
  sha256: (data: Uint8Array) => createHash('sha256').update(data).digest(),
  randomBytes: (n: number) => new Uint8Array(randomBytes(n)),
  timingSafeEqual: (a: Uint8Array, b: Uint8Array) => timingSafeEqual(a, b),
} as unknown as Platform;

const AUTHORITY = 'localhost:8443';

function fakeHost(log: object[], refuseNonce = false): RestSessionHost {
  let issued = 0;
  return {
    platform: PLATFORM,
    holder: new MacHolderSigner(PLATFORM, new Uint8Array(32).fill(1)),
    async control(request) {
      log.push(request);
      const op = (request as { op: string }).op;
      if (op === 'open_rest_session') {
        return {
          kind: 'rest_session_opened',
          handle: new Uint8Array(32).fill(2),
          generation: 0,
          generation_nonce: new Uint8Array(32).fill(3),
          certificate_sha256: new Uint8Array(32).fill(4),
          expires_at_ns: 5n,
          query_version_min: 2,
          query_version_max: 7,
        };
      }
      if (refuseNonce) return { kind: 'error', code: 'server_busy' };
      issued += 1;
      return { kind: 'rest_nonces_issued', nonces: new Uint8Array(32).fill(issued), ttl_ms: 30_000 };
    },
    async carry(request, transport) {
      const reply = await transport(new TextEncoder().encode((request as { op: string }).op));
      return { kind: 'pong', bytes: reply };
    },
  };
}

function replying(sent: Array<Record<string, string> | undefined>): RestFetch {
  return async (_url, init) => {
    sent.push(init.headers);
    return { status: 200, arrayBuffer: async () => new Uint8Array([9]).buffer };
  };
}

describe('a batch carried over REST', () => {
  it('has its results under the aliases of the request', async () => {
    const framer = {
      recv: () => new Promise<Uint8Array>(() => {}),
      send: () => {},
      close: async () => {},
    } as unknown as WsFramer;
    const channel = new RequestChannel(
      PLATFORM,
      framer,
      {} as ChannelSession,
      {} as SubscriptionRouter,
      new DictionaryCache(),
      0,
      async () => { throw new Error('no dictionary work expected'); },
      () => {},
    );
    const reply = await channel.carry(
      { op: 'execute', query_version: 1, db: 'app', batch: { id: 'mine', queries: { read: { from: 'users' } } } },
      async () => encodeDbResponse({
        kind: 'batch',
        response: { id: 0, results: { 0: { records: [] } }, execution_plan: [], execution_time_us: 0 },
      } as never),
    );
    const response = reply['response'] as { id: unknown; results: Record<string, unknown> };
    expect(response.id).toBe('mine');
    expect(Object.keys(response.results)).toEqual(['read']);
  });
});

describe('RestSession', () => {
  it('takes a fresh nonce for every request', async () => {
    const log: object[] = [];
    const sent: Array<Record<string, string> | undefined> = [];
    const rest = await RestSession.open(fakeHost(log), AUTHORITY, { fetch: replying(sent) });
    expect(rest.expiresAtNs).toBe(5n);
    await rest.request({ op: 'ping' });
    await rest.request({ op: 'ping' });
    expect(log.map((request) => (request as { op: string }).op)).toEqual([
      'open_rest_session',
      'issue_rest_nonces',
      'issue_rest_nonces',
    ]);
    expect(sent[0]!['X-Shamir-Rest-Nonce']).not.toBe(sent[1]!['X-Shamir-Rest-Nonce']);
  });

  it('takes the request deadline of its connection', async () => {
    const hung: RestFetch = (_url, init) => new Promise((_, reject) => {
      init.signal?.addEventListener('abort', () => reject(new Error('aborted')));
    });
    const host = { ...fakeHost([]), requestTimeoutMs: 20 };
    const rest = await RestSession.open(host, AUTHORITY, { fetch: hung });
    await expect(rest.request({ op: 'ping' })).rejects.toBeInstanceOf(RestUnknownOutcomeError);
  }, 5_000);

  it('refuses a non-canonical authority before asking the server', async () => {
    const log: object[] = [];
    await expect(RestSession.open(fakeHost(log), 'https://host')).rejects.toBeInstanceOf(RestConfigError);
    expect(log).toEqual([]);
  });

  it('reports a lost reply as unknown and does not resend', async () => {
    let calls = 0;
    const lost: RestFetch = async () => {
      calls += 1;
      throw new Error('socket hang up');
    };
    const rest = await RestSession.open(fakeHost([]), AUTHORITY, { fetch: lost });
    await expect(rest.request({ op: 'ping' })).rejects.toBeInstanceOf(RestUnknownOutcomeError);
    expect(calls).toBe(1);
  });

  it('passes on a connection that never carried the request', async () => {
    const unreachable: RestFetch = async () => {
      throw new RestNotSentError('refused');
    };
    const rest = await RestSession.open(fakeHost([]), AUTHORITY, { fetch: unreachable });
    await expect(rest.request({ op: 'ping' })).rejects.toBeInstanceOf(RestNotSentError);
  });

  it('negotiates the query-version major from the rest_session_opened range', async () => {
    const log: object[] = [];
    const rest = await RestSession.open(fakeHost(log), AUTHORITY, { fetch: replying([]) });
    expect(rest.queryVersion).toBe(5);
  });

  it('refuses an unannounced REST query-version range with the typed error', async () => {
    const host = fakeHost([]);
    const opened = host as unknown as { control(r: object): Promise<Record<string, unknown>> };
    const rawControl = opened.control.bind(host);
    opened.control = async (r: object) => {
      const reply = await rawControl(r);
      if ((reply as { kind?: string }).kind !== 'rest_session_opened') return reply;
      // A grant that announces no range: the reply LACKS the two optional
      // members. The REAL reply path is exercised — the five-member value is
      // encoded and decoded again through the production reply decoder the
      // channel uses (`decodeDbReply`), so the decoded object is what the
      // host hands to `RestSession.open`.
      const { query_version_min: _min, query_version_max: _max, ...legacy } = reply;
      const decoded = decodeDbReply(encodeDbResponse(legacy as { kind: string }));
      // The members are decoder-optional `Option<u8>`: absent decodes as
      // `null`, never the `missing struct field` decode error.
      expect(decoded['query_version_min']).toBe(null);
      expect(decoded['query_version_max']).toBe(null);
      return decoded;
    };
    let threw: unknown;
    try {
      await RestSession.open(host, AUTHORITY, { fetch: replying([]) });
    } catch (err) {
      threw = err;
    }
    expect(threw).toBeInstanceOf(QueryVersionIncompatibleError);
    expect((threw as { code: string }).code).toBe('query_version_incompatible');
    expect((threw as { serverMin: number | null }).serverMin).toBe(null);
  });

  it('stamps the REST major on a generically carried request', async () => {
    // `RestSessionHost.carry` is the seam: `RestSession.request` passes the
    // session's negotiated major so the carrier stamps it over whatever the
    // builder embedded (`execute` embeds it explicitly; every other carried
    // request relies on the stamp).
    let carriedVersion: number | undefined;
    const host: RestSessionHost = {
      ...fakeHost([]),
      async carry(request, transport, queryVersion) {
        carriedVersion = queryVersion;
        const reply = await transport(new TextEncoder().encode((request as { op: string }).op));
        return { kind: 'pong', bytes: reply };
      },
    };
    const rest = await RestSession.open(host, AUTHORITY, { fetch: replying([]) });
    await rest.request({ op: 'execute', query_version: 1, db: 'app', batch: {} });
    expect(carriedVersion).toBe(5);
  });

  it('surfaces a refused nonce as the server error and sends nothing', async () => {
    const sent: Array<Record<string, string> | undefined> = [];
    const rest = await RestSession.open(fakeHost([], true), AUTHORITY, { fetch: replying(sent) });
    await expect(rest.request({ op: 'ping' })).rejects.toBeInstanceOf(ShamirDbError);
    expect(sent).toEqual([]);
  });
});
