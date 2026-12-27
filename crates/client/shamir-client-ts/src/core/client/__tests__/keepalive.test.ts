/**
 * Keepalive timing (fake timers, no real peer): the schedule is a chain of
 * one-shot timeouts anchored on the monotonic time of the last frame that
 * actually left the channel, so a mid-period send defers the ping by exactly
 * one full quiet period after it. The client is a bare prototype instance
 * with an injected fake channel — `ShamirClient`'s constructor is never run.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';
import { ShamirClient } from '../client.js';

const PERIOD = 1_000;

/** A bare client (no constructor) over a fake channel; `performance.now()` is the fake clock. */
function bareClient(): {
  client: ShamirClient;
  lastSend: { at: number };
  sends: number[];
} {
  const lastSend = { at: performance.now() };
  const sends: number[] = [];
  const channel = {
    /** Mirrors `RequestChannel.isClosed`. */
    isClosed: false,
    msSinceLastSend: (): number => performance.now() - lastSend.at,
    /** The keepalive's own send: anchors the quiet clock on a real send. */
    send: vi.fn((): Promise<Record<string, unknown>> => {
      sends.push(performance.now());
      lastSend.at = performance.now();
      return Promise.resolve({ kind: 'pong' });
    }),
  };
  const client = Object.create(ShamirClient.prototype) as ShamirClient;
  (client as unknown as { channel: unknown }).channel = channel;
  return { client, lastSend, sends };
}

describe('ShamirClient keepalive timing (fake timers, bare prototype client)', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('a mid-period send defers the ping exactly one full quiet period', async () => {
    vi.useFakeTimers();
    const t0 = performance.now();
    const { client, lastSend, sends } = bareClient();
    client.setKeepalive(PERIOD);

    // Traffic at t=500, mid-period.
    await vi.advanceTimersByTimeAsync(500);
    lastSend.at = performance.now();

    // t=1499: only 999 ms of silence since the send — nothing yet.
    await vi.advanceTimersByTimeAsync(999);
    expect(sends).toEqual([]);

    // t=1500: exactly one full quiet period after the send — exactly one ping.
    await vi.advanceTimersByTimeAsync(1);
    expect(sends).toEqual([t0 + 1_500]);
  });

  it('traffic at t=600 pings at t=1600: one quiet period after the send', async () => {
    vi.useFakeTimers();
    const t0 = performance.now();
    const { client, lastSend, sends } = bareClient();
    client.setKeepalive(PERIOD);

    await vi.advanceTimersByTimeAsync(600);
    lastSend.at = performance.now();

    await vi.advanceTimersByTimeAsync(999); // t=1599
    expect(sends).toEqual([]);

    await vi.advanceTimersByTimeAsync(1); // t=1600
    expect(sends).toEqual([t0 + 1_600]);
  });

  it('re-applying the period in force does not restart the schedule', async () => {
    vi.useFakeTimers();
    const t0 = performance.now();
    const { client, sends } = bareClient();
    client.setKeepalive(PERIOD);
    // Advance 600 ms, then re-apply the same period twice: the schedule must
    // keep its phase, so the first ping stays at t=1000, not 1600.
    await vi.advanceTimersByTimeAsync(600);
    client.setKeepalive(PERIOD);
    client.setKeepalive(PERIOD);
    await vi.advanceTimersByTimeAsync(399); // t=999
    expect(sends).toEqual([]);
    await vi.advanceTimersByTimeAsync(1); // t=1000
    expect(sends).toEqual([t0 + 1_000]);
  });
});
