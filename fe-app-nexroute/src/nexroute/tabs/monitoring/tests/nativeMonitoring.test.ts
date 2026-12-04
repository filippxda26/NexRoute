import { describe, expect, it } from 'vitest';
import { formatNativeMonitoring } from '../nativeMonitoring';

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
