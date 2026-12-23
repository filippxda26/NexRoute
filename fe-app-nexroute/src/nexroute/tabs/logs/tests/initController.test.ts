import { beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  checkLogPage: vi.fn(),
  checkLogs: vi.fn(),
  exportLogs: vi.fn(),
  clearLogs: vi.fn(),
}));

function logPage(text: string, start = 0, generation = 'g1') {
  const end = start + new TextEncoder().encode(text).length;
  return {
    success: true,
    data: {
      kind: 'page',
      text,
      start,
      end,
      size: end,
      cursor: end,
      generation,
    },
  };
}

vi.mock('../../../methods', () => ({
  NexRouteShellMethods: {
    checkLogs: mocks.checkLogs,
    exportLogs: mocks.exportLogs,
    checkLogPage: mocks.checkLogPage,
    clearLogs: mocks.clearLogs,
  },
}));
vi.mock('../../../../helpers/onMount', () => ({ onMount: async () => ({}) }));
vi.mock('../../../../icons', () => ({ renderSearchIcon24: () => ({}) }));

function page() {
  const nodes: Record<string, Record<string, unknown>> = {};
  const node = (id: string) =>
    (nodes[id] ??= {
      textContent: 'Loading logs...',
      value: '',
      checked: false,
      disabled: false,
      scrollTop: 0,
      scrollLeft: 0,
      scrollHeight: 0,
      clientHeight: 0,
      offsetParent: {},
      classList: { toggle() {} },
      setAttribute() {},
      addEventListener(event: string, listener: () => void) {
        nodes[id][event] = listener;
      },
    });
  vi.stubGlobal('document', {
    hidden: false,
    getElementById: node,
    querySelector: () => null,
  });
  vi.stubGlobal('requestAnimationFrame', (callback: () => void) => callback());
  return node;
}

beforeEach(() => {
  vi.resetModules();
  mocks.checkLogs.mockReset();
  mocks.exportLogs.mockReset();
  mocks.checkLogPage.mockReset();
  mocks.clearLogs.mockReset();
});

async function openedOn(tab: string) {
  const { store } = await import('../../../services/store.service');
  store.set({ tabService: { current: tab, all: [] } });
  const { initController } = await import('../initController');
  return initController;
}

async function switchTo(tab: string) {
  const { store } = await import('../../../services/store.service');
  store.set({ tabService: { current: tab, all: [] } });
}

describe('the Logs tab', () => {
  it('says there are no logs once an empty log arrives', async () => {
    const node = page();
    mocks.checkLogPage.mockResolvedValue(logPage(''));
    const initController = await openedOn('logs');

    await initController();
    await Promise.resolve();

    expect(node('logs-output').textContent).toBe('No logs available');
  });

  it('says the read failed when it did', async () => {
    const node = page();
    mocks.checkLogPage.mockResolvedValue({ success: false, error: 'refused' });
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const initController = await openedOn('logs');

    await initController();
    await Promise.resolve();

    expect(node('logs-output').textContent).toBe('Failed to load logs');
  });

  it('names the buttons for what a search found', async () => {
    const node = page();
    mocks.checkLogPage.mockResolvedValue(logPage('one\ntwo'));
    node('logs-search').value = 'two';
    const initController = await openedOn('logs');

    await initController();
    await Promise.resolve();

    expect(node('logs-output').textContent).toBe('two');
    expect(node('logs-copy').textContent).toBe('Copy matching');
    expect(node('logs-download').textContent).toBe('Download matching');
  });

  it('keeps the plain labels without a search', async () => {
    const node = page();
    mocks.checkLogPage.mockResolvedValue(logPage('one\ntwo'));
    const initController = await openedOn('logs');

    await initController();
    await Promise.resolve();

    expect(node('logs-copy').textContent).toBe('Copy');
    expect(node('logs-download').textContent).toBe('Download');
  });

  it('clears the router file and shows only new server log lines', async () => {
    vi.useFakeTimers();
    const node = page();
    mocks.checkLogPage.mockResolvedValue(logPage('one\ntwo'));
    mocks.clearLogs.mockImplementation(async () => {
      mocks.checkLogPage.mockResolvedValue(logPage(''));
      return { success: true, data: null };
    });
    const initController = await openedOn('logs');

    await initController();
    await Promise.resolve();
    await (node('logs-clear').click as () => Promise<void>)();

    expect(mocks.clearLogs).toHaveBeenCalledTimes(1);
    expect(node('logs-output').textContent).toBe('No logs available');
    expect(node('logs-copy').disabled).toBe(true);
    expect(node('logs-download').disabled).toBe(true);
    await vi.advanceTimersByTimeAsync(2000);
    expect(node('logs-output').textContent).toBe('No logs available');

    mocks.checkLogPage.mockResolvedValue(logPage('three'));
    await vi.advanceTimersByTimeAsync(2000);
    expect(node('logs-output').textContent).toBe('three');
    vi.useRealTimers();
  });

  it('starts at the newest page and loads older lines only on demand', async () => {
    vi.useFakeTimers();
    const node = page();
    mocks.checkLogPage
      .mockResolvedValueOnce(logPage('new\n', 4))
      .mockResolvedValueOnce(logPage('old\n'));
    const initController = await openedOn('logs');

    await initController();
    await Promise.resolve();
    expect(node('logs-output').textContent).toBe('new');
    expect(mocks.checkLogPage).toHaveBeenCalledTimes(1);
    expect(mocks.checkLogs).not.toHaveBeenCalled();
    expect(mocks.exportLogs).not.toHaveBeenCalled();
    await (node('logs-older').click as () => Promise<void>)();
    expect(mocks.checkLogPage).toHaveBeenLastCalledWith({
      before: 4,
      generation: 'g1',
    });
    expect(node('logs-output').textContent).toBe('old\nnew');
    await vi.advanceTimersByTimeAsync(4000);
    expect(mocks.checkLogPage).toHaveBeenCalledTimes(2);
    vi.useRealTimers();
  });

  it('bounds the displayed window while loading older pages', async () => {
    vi.useFakeTimers();
    const node = page();
    const chunk = 'x'.repeat(32767) + '\n';
    mocks.checkLogPage.mockResolvedValueOnce(logPage(chunk, 20 * 32768));
    for (let i = 19; i >= 0; i--) {
      mocks.checkLogPage.mockResolvedValueOnce(logPage(chunk, i * 32768));
    }
    const initController = await openedOn('logs');
    await initController();
    await Promise.resolve();
    for (let i = 0; i < 20; i++) {
      await (node('logs-older').click as () => Promise<void>)();
    }
    expect(String(node('logs-output').textContent).length).toBeLessThanOrEqual(
      512 * 1024,
    );
    expect(node('logs-older').disabled).toBe(true);
    expect(mocks.checkLogPage).toHaveBeenCalledTimes(21);
    vi.useRealTimers();
  });

  it('recovers a stale history offset by returning to the newest page', async () => {
    const node = page();
    mocks.checkLogPage
      .mockResolvedValueOnce(logPage('new\n', 4))
      .mockResolvedValueOnce({ success: true, data: { kind: 'changed' } })
      .mockResolvedValueOnce(logPage('rotated', 0, 'g2'));
    const initController = await openedOn('logs');
    await initController();
    await Promise.resolve();
    await (node('logs-older').click as () => Promise<void>)();
    expect(node('logs-output').textContent).toBe('rotated');
    expect(mocks.checkLogPage).toHaveBeenLastCalledWith({});
  });

  it('reads nothing while another tab is shown, and reads once it is', async () => {
    vi.useFakeTimers();
    page();
    mocks.checkLogPage.mockResolvedValue(logPage('line'));
    const initController = await openedOn('section');

    await initController();
    await vi.advanceTimersByTimeAsync(6000);
    expect(mocks.checkLogPage).not.toHaveBeenCalled();

    await switchTo('logs');
    await vi.advanceTimersByTimeAsync(0);
    expect(mocks.checkLogPage).toHaveBeenCalledTimes(1);
    vi.useRealTimers();
  });
});
