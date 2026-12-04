import { describe, expect, it } from 'vitest';
import {
  formatNativeMonitoring,
  nativeFlowHost,
  NativeDNSEvent,
  NativeFlow,
} from '../nativeMonitoring';

describe('native monitoring summary', () => {
  it('distinguishes real zero counters from unavailable sources', () => {
    expect(
      formatNativeMonitoring({
        routing: { packets: 0, bytes: 0 },
        dns: { direct: 0, core: 0, errors: 0 },
      }),
    ).toContain('Native Direct / Bypass (rule hits, all devices): 0 (0 B)');
    expect(formatNativeMonitoring()).toContain(
      'Native routing statistics unavailable',
    );
    expect(formatNativeMonitoring()).toContain(
      'Native Direct DNS statistics unavailable',
    );
  });

  it('keeps upstream responses separate from forwarding errors', () => {
    const text = formatNativeMonitoring({
      routing: null,
      dns: { direct: 8, core: 3, errors: 1 },
    });
    expect(text).toContain('System DNS: 8');
    expect(text).toContain('Core DNS: 3');
    expect(text).toContain('DNS forwarding errors: 1');
    expect(text).toContain('Native routing statistics unavailable');
  });
});

describe('native DNS hints', () => {
  const flow: NativeFlow = {
    id: '1',
    source: '192.168.1.5',
    destination: '8.8.8.8',
    sourcePort: 10000,
    destinationPort: 443,
    network: 'tcp',
    system: false,
    route: 'direct',
  };
  const event: NativeDNSEvent = {
    id: '1',
    domain: 'example.com',
    source: flow.source,
    network: 'udp',
    system: false,
    qtype: 1,
    started: 100,
    ended: 200,
    upload: 30,
    download: 40,
    answers: [{ address: flow.destination, expires: 300 }],
  };

  it('only correlates unambiguous, unexpired answers from the same source', () => {
    expect(nativeFlowHost(flow, [event], 250)).toBe('example.com');
    expect(nativeFlowHost(flow, [event], 300)).toBeUndefined();
    expect(
      nativeFlowHost(flow, [{ ...event, source: '192.168.1.6' }], 250),
    ).toBeUndefined();
    expect(
      nativeFlowHost(flow, [event, { ...event, domain: 'other.com' }], 250),
    ).toBeUndefined();
  });
});
