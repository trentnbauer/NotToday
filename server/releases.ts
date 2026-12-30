// "What's new", from the releases on GitHub. The server asks, so everyone here shares one answer an hour.
export type Release = { version: string; date: string; url: string; items: string[] };

/** A line of GitHub's notes as plain text, without who wrote it and where. */
const plain = (l: string) => l.replace(/^[-*]\s+/, '').replace(/\s+by\s+@[\w-]+(\[bot\])?(\s+in\s+\S+)?/gi, '').replace(/\[([^\]]+)\]\([^)]*\)/g, '$1').replace(/https?:\/\/\S+/g, '').replace(/[`*]{1,3}/g, '').replace(/\s+/g, ' ').trim();

export function createReleases(doFetch: typeof fetch = fetch) {
  let list: Release[] = [], next = 0;
  return async (): Promise<Release[]> => {
    if (Date.now() < next) return list;
    next = Date.now() + 10 * 60_000;
    try {
      const r = await doFetch('https://api.github.com/repos/trentnbauer/NotTonight/releases?per_page=20', { headers: { accept: 'application/vnd.github+json', 'user-agent': 'nottonight' }, signal: AbortSignal.timeout(8000) });
      if (!r.ok) return list;
      list = (await r.json() as { draft: boolean; prerelease: boolean; tag_name: string; published_at: string; html_url: string; body: string | null }[]).filter((x) => !x.draft && !x.prerelease)
        .map((x) => ({ version: x.tag_name.replace(/^v/, ''), date: x.published_at.slice(0, 10), url: /^https:\/\/github\.com\//.test(x.html_url) ? x.html_url : '', items: (x.body ?? '').split(/\r?\n/).filter((l) => /^[-*]\s/.test(l)).map(plain).filter(Boolean).slice(0, 30) }));
      next = Date.now() + 3_600_000;
    } catch { /* offline: what was read before */ }
    return list;
  };
}
