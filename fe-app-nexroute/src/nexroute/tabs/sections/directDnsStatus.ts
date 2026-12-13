export interface DirectDnsStatus {
  installed: boolean;
  relay: boolean;
  compatible: boolean;
}

// Fail closed if either helper is missing, incompatible, or cannot be checked.
export function directDnsAvailable(data?: DirectDnsStatus): boolean {
  return (
    data?.installed === true &&
    data.relay === true &&
    data.compatible === true
  );
}

// Put availability before the explanation, without changing the saved preference.
export function directDnsDescription(
  description: string,
  data?: DirectDnsStatus,
): string {
  let status = _('Could not check IP matcher availability.');
  if (typeof data?.installed === 'boolean') {
    if (!data.installed) {
      status = _(
        'IP matcher not installed; normal Direct DNS remains available.',
      );
    } else if (!data.relay) {
      status = _('Native Direct DNS relay is not installed.');
    } else if (!data.compatible) {
      status = _('IP matcher and relay versions are incompatible.');
    } else {
      status = _('IP matcher available; apply settings to activate.');
    }
  }
  return `${status} ${description}`;
}
