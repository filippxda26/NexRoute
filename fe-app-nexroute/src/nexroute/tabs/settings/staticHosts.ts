import { analyzeStaticHosts } from '../../../validators/validateStaticHosts';
import {
  asciiHostname,
  validAsciiDomain,
} from '../../../validators/validateDomain';
import { configureTextareaOption } from '../../cbi/annotatedTextarea';
import {
  SINGLE_FIELD_MODAL_CLASS,
  ensureSingleFieldModalStyles,
} from '../../cbi/modal';
import { E } from '../../../helpers/element';

// One address per line with its names, in both families.
export const STATIC_HOSTS_PLACEHOLDER = [
  '192.168.1.10 nas.local',
  '10.0.0.5 printer.local printer',
  '2606:4700::1111 dns.example',
].join('\n');

type DnsTextField = {
  name: string;
  title: string;
  description: string;
  placeholder: string;
  analyze: typeof analyzeStaticHosts;
};

function analyzeEchIgnoreDomains(
  text: string,
): ReturnType<typeof analyzeStaticHosts> {
  const annotations: ReturnType<typeof analyzeStaticHosts>['annotations'] = [];
  const errors: string[] = [];
  let offset = 0;

  for (const rawLine of text.split('\n')) {
    const line = rawLine.split('#', 1)[0].trim();
    if (line) {
      const ascii = asciiHostname(line.toLowerCase());
      if (/[\\%?]/.test(line) || !ascii || !validAsciiDomain(ascii)) {
        const reason = _('Invalid domain');
        const start = offset + rawLine.indexOf(line);
        annotations.push({ start, end: start + line.length, message: reason });
        errors.push(`${line}: ${reason}`);
      }
    }
    offset += rawLine.length + 1;
  }

  return { valid: !errors.length, message: errors.join('\n'), annotations };
}

function configureDnsTextTextarea(option: CBIOption, field: DnsTextField) {
  option.rows = 16;
  option.wrap = 'soft';
  option.rmempty = true;
  option.placeholder = field.placeholder;
  option.validate = function (_section_id: string, value: string) {
    const analysis = field.analyze(`${value || ''}`);
    return analysis.valid ? true : analysis.message;
  };
}

function showDnsTextModal(
  textareaNode: HTMLTextAreaElement,
  field: DnsTextField,
) {
  const data = { settings: { [field.name]: textareaNode.value || '' } };
  const map = new form.JSONMap(data);
  const itemSection = map.section(form.NamedSection, 'settings');
  itemSection.anonymous = true;
  itemSection.addremove = false;

  const records = itemSection.option(
    form.TextValue,
    field.name,
    field.title,
  );
  configureDnsTextTextarea(records, field);
  configureTextareaOption(records, field.analyze);

  const save = () =>
    map
      .parse()
      .then(() => {
        const value =
          `${map.data.get(map.config, 'settings')![field.name] || ''}`
            .replace(/\r/g, '')
            .trim();

        textareaNode.value = value ? `${value}\n` : '';
        textareaNode.dispatchEvent(new Event('change', { bubbles: true }));
        ui.hideModal();
      })
      .catch(() => {});

  ensureSingleFieldModalStyles();

  return map.render().then((nodes) => {
    nodes.classList.add(SINGLE_FIELD_MODAL_CLASS);
    ui.showModal(
      field.title,
      [
        nodes,
        E('div', { class: 'button-row' }, [
          E(
            'button',
            {
              class: 'btn cbi-button',
              type: 'button',
              click: () => ui.hideModal(),
            },
            _('Close'),
          ),
          ' ',
          E(
            'button',
            {
              class: 'btn cbi-button cbi-button-positive important',
              type: 'button',
              click: save,
            },
            _('Save'),
          ),
        ]),
      ],
      'cbi-modal',
    );

    const editor = nodes.querySelector('textarea');
    if (editor) {
      editor.focus();
    }
  });
}

function createDnsTextOption(section: CBISection, field: DnsTextField) {
  const option = section.option(
    form.TextValue,
    field.name,
    field.title,
    field.description,
  );
  configureDnsTextTextarea(option, field);

  const renderTextarea = option.renderWidget;
  option.renderWidget = function (
    section_id: string,
    option_index: string,
    cfgvalue: unknown,
  ) {
    const widget = renderTextarea.call(
      this,
      section_id,
      option_index,
      cfgvalue,
    ) as HTMLElement;
    const textareaNode = widget.querySelector
      ? widget.querySelector('textarea')
      : null;

    if (!textareaNode) {
      return widget;
    }

    widget.style.display = 'none';

    return E('div', {}, [
      widget,
      E(
        'button',
        {
          class: 'btn cbi-button cbi-button-action',
          type: 'button',
          click: (event) => {
            event.preventDefault();
            showDnsTextModal(textareaNode, field);
          },
        },
        _('Edit'),
      ),
    ]);
  };

  return option;
}

export function createStaticHostsOption(section: CBISection) {
  return createDnsTextOption(section, {
    name: 'static_hosts_text',
    title: _('Static DNS records'),
    description: _('Fixed addresses for domains in the hosts format'),
    placeholder: STATIC_HOSTS_PLACEHOLDER,
    analyze: analyzeStaticHosts,
  });
}

export function createEchIgnoreOption(section: CBISection) {
  const option = createDnsTextOption(section, {
    name: 'dns_ech_ignore_domains',
    title: _('Ignore ECH for domains'),
    description: _(
      'Reject HTTPS DNS records (type 65) for these exact domains, one per line. A and AAAA records are unchanged.',
    ),
    placeholder: 'static.yani.tv\nexample.com',
    analyze: analyzeEchIgnoreDomains,
  });
  option.depends('dns_https_records_enabled', '1');
  option.retain = true;
  return option;
}
