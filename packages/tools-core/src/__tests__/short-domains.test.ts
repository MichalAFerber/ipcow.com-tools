import { describe, it, expect } from 'vitest';
import {
  RESOLVE_ONLY_SHORT_DOMAINS,
  SHORT_DOMAINS,
  isCreatableShortDomain,
  isShortDomain,
} from '../net/short-domains';

// Literal hosts, not the exported lists: a test that loops over a list passes when an entry is
// deleted from it, and that deletion is what would break live links.
describe('short domains', () => {
  it.each(['73mp.net', 'shortcow.com'])('%s takes new links and resolves', (host) => {
    expect(isCreatableShortDomain(host)).toBe(true);
    expect(isShortDomain(host)).toBe(true);
  });

  it.each(['n9a.us', 'n48.us'])('%s resolves but takes no new links', (host) => {
    expect(isShortDomain(host)).toBe(true);
    expect(isCreatableShortDomain(host)).toBe(false);
  });

  it.each(['ipcow.com', 'www.n9a.us', 'N9A.US', ''])('%j is not a short domain', (host) => {
    expect(isShortDomain(host)).toBe(false);
    expect(isCreatableShortDomain(host)).toBe(false);
  });

  it('offers only the creatable domains, default first', () => {
    expect(SHORT_DOMAINS).toEqual(['73mp.net', 'shortcow.com']);
    expect(RESOLVE_ONLY_SHORT_DOMAINS).toEqual(['n9a.us', 'n48.us']);
  });
});
