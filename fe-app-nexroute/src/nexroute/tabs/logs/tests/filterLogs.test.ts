import { describe, expect, it } from 'vitest';
import { filterLogText, groupConnectionErrors } from '../filterLogs';

const logs = [
  'daemon.info sing-box[123]: started',
  'user.notice nexroute: [info] sing-box configuration generated',
  'user.err nexroute: [error] failed to start',
].join('\n');

describe('log filtering', () => {
  it('shows all logs by default and filters them by search text', () => {
    expect(filterLogText(logs, '')).toBe(logs);
    expect(filterLogText(`${logs}\n`, '')).toBe(logs);
    expect(filterLogText(logs, 'ERROR')).toBe(
      'user.err nexroute: [error] failed to start',
    );
  });
});

function eof(
  second: string,
  outbound = 'Germany',
  target = '149.154.167.41:443',
) {
  return `Sun Dec 13 03:00:${second} 2026 daemon.err sing-box[20164]: ERROR[3991] [194280816 152ms] connection: open connection to ${target} using outbound/vless[${outbound}]: EOF`;
}

describe('grouping short bursts of connection EOF', () => {
  it('counts each outbound separately and leaves other errors visible', () => {
    const other = eof('04').replace(': EOF', ': timeout');
    const raw = [
      eof('02'),
      eof('02', 'Vanya'),
      eof('03'),
      eof('03', 'Vanya'),
      eof('04'),
      eof('04', 'Vanya'),
      other,
    ].join('\n');
    const compact = groupConnectionErrors(raw);
    expect(compact).toContain(
      'Repeated connection EOF via vless[Germany]: 3 errors',
    );
    expect(compact).toContain(
      'Repeated connection EOF via vless[Vanya]: 3 errors',
    );
    expect(compact).toContain(other);
    expect(compact.split('\n')).toHaveLength(3);
  });

  it('keeps the order of interleaved isolated errors', () => {
    const raw = [eof('02'), eof('03', 'Vanya'), eof('04')].join('\n');
    expect(groupConnectionErrors(raw)).toBe(raw);
  });

  it('does not combine different time buckets or isolated errors', () => {
    const raw = [eof('02'), eof('03'), eof('12')].join('\n');
    expect(groupConnectionErrors(raw)).toBe(raw);
  });
});
