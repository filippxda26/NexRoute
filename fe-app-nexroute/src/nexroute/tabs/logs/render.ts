import { E } from '../../../helpers/element';

function renderActionButton(id: string, label: string) {
  return E(
    'button',
    {
      id,
      class: 'btn cbi-button',
      type: 'button',
      title: label,
    },
    label,
  );
}

export function render() {
  return E('div', { id: 'logs-status', class: 'fkp_logs-page' }, [
    E('div', { class: 'fkp_logs-page__toolbar' }, [
      E('div', { class: 'fkp_logs-page__controls' }, [
        E('label', { class: 'fkp_logs-page__search' }, [
          E('span', { class: 'fkp_logs-page__search-icon' }, []),
          E('input', {
            id: 'logs-search',
            class: 'cbi-input-text fkp_logs-page__search-input',
            type: 'search',
            placeholder: _('Search'),
            autocomplete: 'off',
          }),
        ]),
        E('label', { class: 'fkp_logs-page__checkbox' }, [
          E('input', {
            id: 'logs-auto-refresh',
            class: 'cbi-input-checkbox',
            type: 'checkbox',
            checked: true,
          }),
          E('span', {}, _('Auto refresh')),
        ]),
        E(
          'label',
          {
            class: 'fkp_logs-page__checkbox',
            title: _(
              'Grouping affects the display only; copied and downloaded lines remain ungrouped.',
            ),
          },
          [
            E('input', {
              id: 'logs-group-errors',
              class: 'cbi-input-checkbox',
              type: 'checkbox',
              checked: true,
            }),
            E('span', {}, _('Group repeated EOF errors')),
          ],
        ),
      ]),
      E('div', { class: 'fkp_logs-page__actions' }, [
        E(
          'button',
          {
            id: 'logs-clear',
            class: 'btn cbi-button',
            type: 'button',
            title: _('Clear the NexRoute log file; system logs are kept'),
            disabled: true,
          },
          _('Clear logs'),
        ),
        renderActionButton('logs-copy', _('Copy')),
        renderActionButton('logs-download', _('Download')),
        renderActionButton('logs-download-all', _('Download full journal')),
      ]),
    ]),
    E('div', { class: 'fkp_logs-page__history' }, [
      renderActionButton('logs-older', _('Load older logs')),
      renderActionButton('logs-latest', _('Latest logs')),
      E(
        'span',
        { id: 'logs-scope', role: 'status' },
        _(
          'Search, copy and download use loaded lines. Scroll up for older logs.',
        ),
      ),
    ]),
    E(
      'pre',
      {
        id: 'logs-output',
        class: 'fkp_logs-page__output fkp_logs-page__output--empty',
        tabIndex: 0,
        role: 'log',
        'aria-label': _('NexRoute system logs'),
        'aria-busy': 'true',
      },
      _('Loading logs...'),
    ),
  ]);
}
