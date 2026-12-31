// Alerts on a phone, through ntfy, Discord or Telegram. Each one that is filled in gets every alert.
import type { DatabaseSync } from 'node:sqlite';
import { inLang, langOf, tl, tlog, tx } from '../lib/i18n.ts';
import { type Alert, openAlerts } from './alerts.ts';
import { UserError } from './bans.ts';
import { explain } from './engines.ts';
import { appLink } from './mail.ts';
import type { Settings } from './settings.ts';

type Way = { name: string; needs: string[]; ask: (get: Settings['get'], title: string, text: string, link: string) => { url: string; body: object; headers?: Record<string, string> } };
/** The most characters one message may have. Discord stops at 2,000, the others at about 4,000. */
const MOST = 1900;
const WAYS: Record<string, Way> = {
  ntfy: {
    name: 'ntfy', needs: ['NTFY_URL'], ask: (get, title, message, click) => {
      const { origin, pathname } = new URL(get('NTFY_URL')), token = get('NTFY_TOKEN');
      return { url: `${origin}/`, body: { topic: pathname.slice(1), title, message, ...(click ? { click } : {}) }, ...(token ? { headers: { authorization: `Bearer ${token}` } } : {}) };
    },
  },
  discord: {
    name: 'Discord', needs: ['DISCORD_WEBHOOK'], // names are shown as they are, and never call anyone (@everyone)
    ask: (get, title, text, link) => ({ url: get('DISCORD_WEBHOOK'), body: { content: `**${title}**\n${text.replace(/[\\*_~`|]/g, '\\$&').slice(0, MOST - 200)}\n${link}`.trim(), allowed_mentions: { parse: [] } } }),
  },
  telegram: {
    name: 'Telegram', needs: ['TELEGRAM_BOT_TOKEN', 'TELEGRAM_CHAT_ID'],
    ask: (get, title, text, link) => ({ url: `https://api.telegram.org/bot${get('TELEGRAM_BOT_TOKEN')}/sendMessage`, body: { chat_id: get('TELEGRAM_CHAT_ID'), text: `${title}\n${text}\n${link}`.trim(), link_preview_options: { is_disabled: true } } }),
  },
};

export function createPhone(db: DatabaseSync, settings: Settings, doFetch: typeof fetch = fetch) {
  const { get } = settings, ready = (w: Way) => w.needs.every((n) => get(n));
  const setup = (w: Way) => JSON.stringify([...w.needs, 'NTFY_TOKEN'].map(get));
  /** Alerts that could not be delivered, by way. They are tried again for as long as they last. */
  const waiting = new Map<string, Set<string>>(), failed = new Map<string, { setup: string; problem: string }>();

  /** Sends one message, or throws what went wrong in words, without the address or key it was sent with. */
  async function send(id: string, text: string): Promise<void> {
    const w = WAYS[id], used = setup(w), { url, body, headers } = w.ask(get, 'NotTonight', text.length > MOST - 200 ? `${text.slice(0, MOST - 200)}…` : text, appLink(settings));
    let again = true;
    try {
      const r = await doFetch(url, { method: 'POST', headers: { 'content-type': 'application/json', 'user-agent': 'nottonight', ...headers }, body: JSON.stringify(body), redirect: 'manual', signal: AbortSignal.timeout(20_000) });
      if (!r.ok) {
        again = r.status === 429 || r.status >= 500;
        const o = await r.json().catch(() => null) as Record<string, unknown> | null, said = o?.description ?? o?.message ?? o?.error;
        throw new Error(typeof said === 'string' && said ? tx('It answered: {details}', { details: said.replace(/[\0-\x1f\x7f-\x9f]/g, ' ').slice(0, 200) }) : tx('It answered with an error ({status}).', { status: r.status }));
      }
      await r.body?.cancel();
      failed.delete(id);
    } catch (e) {
      const problem = explain(e, 20);
      failed.set(id, { setup: used, problem });
      throw Object.assign(new UserError(problem, 502), { again });
    }
  }

  return {
    /** Which ways are filled in. */
    on: () => Object.keys(WAYS).filter((id) => ready(WAYS[id])),
    /** What is wrong now, as alerts. Gone after a message arrives, or when the settings change. */
    problems: (): [string, string][] => [...failed].filter(([id, f]) => ready(WAYS[id]) && f.setup === setup(WAYS[id])).map(([id, f]) => [`phone:${id}`, tx('Alerts through {name} don’t arrive: {details}', { name: WAYS[id].name, details: f.problem })]),
    async test(id: unknown): Promise<void> {
      if (typeof id !== 'string' || !Object.hasOwn(WAYS, id) || !ready(WAYS[id])) throw new UserError(tx('Fill this in and save it first.'), 409);
      await send(id, tl('This is the test you asked for. Everything works.'));
    },
    /** Sends the new alerts, and the ones that didn't get through before. Called from a timer: never throws. */
    async tell(fresh: Alert[]): Promise<void> {
      const open = openAlerts(db);
      await Promise.all(Object.keys(WAYS).map(async (id) => {
        const late = waiting.get(id);
        waiting.delete(id);
        if (!ready(WAYS[id])) return;
        const now = [...open.filter((a) => late?.has(a.key) && !fresh.some((f) => f.key === a.key)), ...fresh].filter((a) => a.key !== `phone:${id}`); // no use telling it that it doesn't work
        if (!now.length) return;
        const [l, l2] = langOf(db.prepare("SELECT lang, locale FROM users WHERE lang <> '' ORDER BY id LIMIT 1").get() as { lang: string; locale: string } | undefined);
        try { await inLang(l, l2, () => send(id, now.map((a) => tlog(a.text)).join('\n'))); } catch (e) {
          if ((e as { again?: boolean }).again) waiting.set(id, new Set(now.map((a) => a.key)));
          console.log(`An alert could not be sent through ${WAYS[id].name}: ${(e as Error).message}`);
        }
      }));
    },
  };
}
export type Phone = ReturnType<typeof createPhone>;
