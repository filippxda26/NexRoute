import { onMount } from '../../../helpers/onMount';
import { copyToClipboard } from '../../../helpers/copyToClipboard';
import { downloadAsTxt } from '../../../helpers/downloadAsTxt';
import { renderSearchIcon24 } from '../../../icons';
import { NexRouteShellMethods, type LogPage } from '../../methods';
import { isActiveLuciTab } from '../../helpers/isActiveLuciTab';
import { store } from '../../services/store.service';
import { filterLogText, groupConnectionErrors } from './filterLogs';

const AUTO_REFRESH_INTERVAL_MS = 2000;
const VIEW_BYTES = 512 * 1024;

let controllerInitialized = false;
let loading = false;
let rawLogs = '';
let logsLoaded = false;
let pages: LogPage[] = [];
let viewingHistory = false;

// The theme lays an inactive tab out at zero height instead of hiding it, so the tab service
// says which tab is shown.
function logsTabShown() {
  return (
    !document.hidden &&
    (store.get().tabService.current === 'logs' || isActiveLuciTab('logs'))
  );
}

function element<T extends HTMLElement>(id: string) {
  return document.getElementById(id) as T;
}

function getSearchQuery() {
  return element<HTMLInputElement>('logs-search').value;
}

function getVisibleLogs() {
  return filterLogText(rawLogs, getSearchQuery());
}

// With a search typed in, Copy and Download say they hand over only what it found.
function renderActionButton(id: string, label: string, disabled: boolean) {
  const button = element<HTMLButtonElement>(id);
  button.textContent = label;
  button.title = label;
  button.disabled = disabled;
}

function renderLogs(scrollToTop = false) {
  const output = element<HTMLPreElement>('logs-output');
  const visibleLogs = getVisibleLogs();
  const compact = element<HTMLInputElement>('logs-group-errors').checked;
  const displayedLogs = compact
    ? groupConnectionErrors(visibleLogs)
    : visibleLogs;
  const searching = getSearchQuery().trim() !== '';

  output.textContent =
    displayedLogs ||
    (rawLogs ? _('No logs match the current filters') : _('No logs available'));
  output.classList.toggle('fkp_logs-page__output--empty', !visibleLogs);
  renderActionButton(
    'logs-copy',
    searching ? _('Copy matching') : _('Copy'),
    !visibleLogs,
  );
  renderActionButton(
    'logs-download',
    searching ? _('Download matching') : _('Download'),
    !visibleLogs,
  );

  renderNavigation();

  if (scrollToTop) {
    output.scrollTop = 0;
    output.scrollLeft = 0;
  }
}

function renderNavigation() {
  element<HTMLButtonElement>('logs-clear').disabled = loading;
  element<HTMLButtonElement>('logs-older').disabled =
    loading || (pages[0]?.start ?? 0) <= 0;
  element<HTMLButtonElement>('logs-latest').disabled =
    loading || !viewingHistory;
  element<HTMLButtonElement>('logs-download-all').disabled =
    loading || !logsLoaded;
  element('logs-scope').textContent = viewingHistory
    ? _('Viewing history. Select Latest logs to resume auto refresh.')
    : _(
        'Search, copy and download use loaded lines. Scroll up for older logs.',
      );
}

function setLoading(nextLoading: boolean) {
  loading = nextLoading;
  element('logs-output').setAttribute('aria-busy', String(nextLoading));
  renderNavigation();
}

function renderPages() {
  rawLogs = pages.map((page) => page.text).join('');
  logsLoaded = true;
  renderLogs();
}

async function fetchLatest(force = false) {
  const last = pages[pages.length - 1];
  const response = await NexRouteShellMethods.checkLogPage(
    !force && last ? { cursor: last.cursor, generation: last.generation } : {},
  );
  if (!response.success) {
    throw new Error(response.error);
  }
  if (response.data.kind === 'unchanged' && last && !force) {
    return;
  }
  if (response.data.kind !== 'page') {
    throw new Error(_('Failed to load logs'));
  }
  pages = [response.data];
  viewingHistory = false;
  renderPages();
  const output = element<HTMLPreElement>('logs-output');
  const previousScrollLeft = output.scrollLeft;
  requestAnimationFrame(() => {
    output.scrollTop = output.scrollHeight;
    output.scrollLeft = previousScrollLeft;
  });
}

async function refreshLogs(force = false) {
  if (loading || (!force && viewingHistory)) {
    return;
  }
  const output = element<HTMLPreElement>('logs-output');
  if (
    !force &&
    logsLoaded &&
    output.scrollHeight - output.scrollTop - output.clientHeight >= 32
  ) {
    return;
  }
  setLoading(true);
  try {
    await fetchLatest(force);
  } catch (error) {
    console.error('[LOGS] Failed to load logs', error);
    if (!logsLoaded) {
      output.textContent = _('Failed to load logs');
    }
  } finally {
    setLoading(false);
  }
}

async function loadOlder() {
  const first = pages[0];
  if (loading || !first || first.start === 0) {
    return;
  }
  const output = element<HTMLPreElement>('logs-output');
  const previousHeight = output.scrollHeight;
  const previousTop = output.scrollTop;
  const previousLeft = output.scrollLeft;
  setLoading(true);
  let failed = false;
  try {
    const response = await NexRouteShellMethods.checkLogPage({
      before: first.start,
      generation: first.generation,
    });
    if (!response.success) {
      throw new Error(response.error);
    }
    const page = response.data;
    if (page.kind === 'changed') {
      // Offsets become invalid after rotation or clearing.
      await fetchLatest(true);
      return;
    }
    if (
      page.kind !== 'page' ||
      page.generation !== first.generation ||
      page.end !== first.start ||
      page.start >= first.start
    ) {
      throw new Error(_('Failed to load logs'));
    }
    pages.unshift(page);
    viewingHistory = true;
    // Keep a sliding window in the browser, even when scrolling through
    // all ten MiB of retained history.
    while (
      pages.length > 1 &&
      pages[pages.length - 1].end - pages[0].start > VIEW_BYTES
    ) {
      pages.pop();
    }
    renderPages();
    requestAnimationFrame(() => {
      output.scrollTop = Math.max(
        0,
        previousTop + output.scrollHeight - previousHeight,
      );
      output.scrollLeft = previousLeft;
    });
  } catch (error) {
    failed = true;
    console.error('[LOGS] Failed to load older logs', error);
  } finally {
    setLoading(false);
    if (failed) {
      element('logs-scope').textContent = _('Failed to load logs');
    }
  }
}

async function clearLogs() {
  if (loading) {
    return;
  }

  setLoading(true);
  try {
    const response = await NexRouteShellMethods.clearLogs();
    if (!response.success) {
      throw new Error(response.error);
    }
    rawLogs = '';
    pages = [];
    viewingHistory = false;
    renderLogs(true);
  } catch (error) {
    console.error('[LOGS] Failed to clear logs', error);
    element('logs-output').textContent = _('Failed to clear logs');
  } finally {
    setLoading(false);
  }
}

function copyVisibleLogs() {
  const visibleLogs = getVisibleLogs();
  if (visibleLogs) {
    copyToClipboard(visibleLogs);
  }
}

function downloadVisibleLogs() {
  const visibleLogs = getVisibleLogs();
  if (visibleLogs) {
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    downloadAsTxt(visibleLogs, `nexroute-logs-${timestamp}`);
  }
}

async function downloadAllLogs() {
  if (loading) {
    return;
  }
  setLoading(true);
  let failed = false;
  try {
    const response = await NexRouteShellMethods.exportLogs();
    if (!response.success) {
      throw new Error(response.error);
    }
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    downloadAsTxt(response.data, `nexroute-logs-${timestamp}`);
  } catch (error) {
    failed = true;
    console.error('[LOGS] Failed to download logs', error);
  } finally {
    setLoading(false);
    if (failed) {
      element('logs-scope').textContent = _('Failed to load logs');
    }
  }
}

export async function initController(): Promise<void> {
  if (controllerInitialized) {
    return;
  }

  controllerInitialized = true;
  await onMount('logs-status');

  const autoRefresh = element<HTMLInputElement>('logs-auto-refresh');
  autoRefresh.checked = true;
  const groupErrors = element<HTMLInputElement>('logs-group-errors');
  groupErrors.checked = true;
  groupErrors.addEventListener('change', () => renderLogs(true));
  document
    .querySelector('.fkp_logs-page__search-icon')
    ?.replaceChildren(renderSearchIcon24());

  element('logs-search').addEventListener('input', () => renderLogs(true));
  autoRefresh.addEventListener('change', () => {
    if (autoRefresh.checked) {
      void refreshLogs(true);
    }
  });
  element('logs-clear').addEventListener('click', clearLogs);
  element('logs-copy').addEventListener('click', copyVisibleLogs);
  element('logs-download').addEventListener('click', downloadVisibleLogs);
  element('logs-download-all').addEventListener('click', downloadAllLogs);
  element('logs-older').addEventListener('click', loadOlder);
  element('logs-latest').addEventListener('click', () => refreshLogs(true));
  const output = element<HTMLPreElement>('logs-output');
  output.addEventListener('scroll', () => {
    if (output.scrollTop <= 24 && output.scrollHeight > output.clientHeight) {
      void loadOlder();
    }
  });

  store.subscribe((next, prev) => {
    if (
      next.tabService.current === 'logs' &&
      prev.tabService.current !== 'logs' &&
      (!logsLoaded || autoRefresh.checked)
    ) {
      void refreshLogs();
    }
  });
  setInterval(() => {
    if (autoRefresh.checked && logsTabShown()) {
      void refreshLogs();
    }
  }, AUTO_REFRESH_INTERVAL_MS);

  if (logsTabShown()) {
    void refreshLogs();
  }
}
