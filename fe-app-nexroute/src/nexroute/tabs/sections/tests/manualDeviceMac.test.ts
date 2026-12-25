import { afterEach, describe, expect, it, vi } from 'vitest';

import { addLocalDeviceSubnetDynamicField } from '../conditions';

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('manual MAC entry in both device fields', () => {
  for (const key of ['source_ip_cidr', 'fully_routed_ips']) {
    it(`validates and stores a MAC in ${key}`, () => {
      const set = vi.fn();
      vi.stubGlobal('uci', { get: () => [], set });
      const option = {} as CBIOption;
      const section = {
        taboption: () => option,
      } as unknown as CBISection;

      addLocalDeviceSubnetDynamicField(section, { key, label: key });

      expect(option.validate('section', 'DA:00:00:00:00:AF')).toBe(true);
      expect(option.validate('section', '@MAC:DA:00:00:00:00:AF')).toBe(true);
      expect(option.validate('section', '2001:db8::1')).toBe(true);
      expect(option.validate('section', '192.0.2.0/24')).toBe(true);
      expect(option.validate('section', '@system')).toBe(true);
      expect(option.validate('section', 'DA:00:00:00:00:ZZ')).not.toBe(true);

      option.write('section', [
        'DA:00:00:00:00:AF',
        '@mac:da:00:00:00:00:af',
        '192.0.2.0/24',
      ]);

      expect(set).toHaveBeenCalledWith('nexroute', 'section', key, [
        '@mac:da:00:00:00:00:af',
        '192.0.2.0/24',
      ]);
    });
  }
});
