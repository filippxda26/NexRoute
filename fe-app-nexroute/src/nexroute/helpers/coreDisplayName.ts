// The backend supplies the package identity. Never guess a legacy name.
export function coreDisplayName(name?: string): string {
  return name || 'sing-box';
}
