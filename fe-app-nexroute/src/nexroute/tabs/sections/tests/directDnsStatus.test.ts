import { describe, expect, it } from 'vitest';
import { directDnsAvailable, directDnsDescription } from '../directDnsStatus';

describe('Native Direct DNS availability', () => {
  const description = 'Only matching rules use native DNS.';

  it.each([
    [undefined, false],
    [{ installed: false, relay: true, compatible: true }, false],
    [{ installed: true, relay: false, compatible: true }, false],
    [{ installed: true, relay: true, compatible: false }, false],
    [{ installed: true, relay: true, compatible: true }, true],
  ] as const)(
    'allows editing only with compatible installed helpers: %s',
    (data, available) => {
      expect(directDnsAvailable(data)).toBe(available);
    },
  );

  it.each([
    [
      { installed: false, relay: false, compatible: false },
      'IP matcher not installed; normal Direct DNS remains available.',
    ],
    [
      { installed: true, relay: false, compatible: false },
      'Native Direct DNS relay is not installed.',
    ],
    [
      { installed: true, relay: true, compatible: false },
      'IP matcher and relay versions are incompatible.',
    ],
    [
      { installed: true, relay: true, compatible: true },
      'IP matcher available; apply settings to activate.',
    ],
    [undefined, 'Could not check IP matcher availability.'],
  ] as const)(
    'puts availability before the explanation: %s',
    (data, status) => {
      expect(directDnsDescription(description, data)).toBe(
        `${status} ${description}`,
      );
    },
  );
});
