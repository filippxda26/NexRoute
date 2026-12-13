export function filterLogText(text: string, query: string) {
  const normalizedQuery = query.trim().toLowerCase();

  return text
    .split(/\r?\n/)
    .filter((line) => {
      if (!line) {
        return false;
      }

      return !normalizedQuery || line.toLowerCase().includes(normalizedQuery);
    })
    .join('\n');
}

// A refreshed log can be a sliding window: find the longest suffix of the
// previous snapshot that is still at the start of the new one.
export function retainedLogLines(previous: string[], next: string[]): number {
  const prefix = Array<number>(next.length).fill(0);
  for (let i = 1, matched = 0; i < next.length; i += 1) {
    while (matched && next[i] !== next[matched]) {
      matched = prefix[matched - 1];
    }
    if (next[i] === next[matched]) {
      matched += 1;
    }
    prefix[i] = matched;
  }

  let matched = 0;
  for (const line of previous) {
    while (matched && (matched === next.length || line !== next[matched])) {
      matched = prefix[matched - 1];
    }
    if (line === next[matched]) {
      matched += 1;
    }
  }
  return matched;
}

// Group only short bursts of the same sing-box EOF by outbound and process.
// This is a presentation helper: the original journal and exports stay intact.
export function groupConnectionErrors(text: string): string {
  const result: string[] = [];
  type Entry = { count: number; outbound: string; prefix: string };
  let entries = new Map<string, Entry>();
  let pending: { line: string; entry: Entry }[] = [];
  let window = '';

  function flush() {
    const emitted = new Set<Entry>();
    for (const { line, entry } of pending) {
      if (entry.count < 3) {
        result.push(line);
      } else if (!emitted.has(entry)) {
        emitted.add(entry);
        const summary = _('Repeated connection EOF via %s: %s errors').format(
          entry.outbound,
          String(entry.count),
        );
        result.push(`${entry.prefix} ${summary}`);
      }
    }
    entries = new Map();
    pending = [];
  }

  for (const line of text.split('\n')) {
    // The full date and ten-second bucket keep a later outage separate.
    const match = line.match(
      /^(.+ \d{2}:\d{2}:\d{2} \d{4} daemon\.err sing-box\[\d+\]:) ERROR\[\d+\] \[\d+ [^\]]+\] connection: (?:open connection to .+|listen packet connection using\s*) using outbound\/(.+): EOF$/,
    );
    if (!match) {
      flush();
      window = '';
      if (line) result.push(line);
      continue;
    }
    const prefix = match[1];
    const bucket = prefix.replace(
      /(\d{2}:\d{2}:\d)\d /,
      (_, part: string) => part + '0 ',
    );
    // Separate by time, but allow interleaved outbounds from the same process.
    if (bucket !== window) {
      flush();
      window = bucket;
    }
    const outbound = match[2];
    let entry = entries.get(outbound);
    if (!entry) {
      entry = { count: 0, outbound, prefix };
      entries.set(outbound, entry);
    }
    entry.count += 1;
    pending.push({ line, entry });
  }
  flush();
  return result.join('\n');
}
