// Sending email: a small SMTP client. A password is only ever sent over an encrypted connection.
import { randomBytes } from 'node:crypto';
import { connect, type Socket } from 'node:net';
import { connect as tlsConnect } from 'node:tls';
import type { DatabaseSync } from 'node:sqlite';
import { inLang, langOf, tl, tlog, tx } from '../lib/i18n.ts';
import { UserError } from './bans.ts';
import type { Settings } from './settings.ts';

const b64 = (s: string) => Buffer.from(s, 'utf8').toString('base64');
const clean = (s: string) => s.replace(/[\r\n]+/g, ' ').trim();
/** A header in any language. */
const word = (s: string) => (/^[\x20-\x7e]*$/.test(s) ? (/[",:;<>@()[\]\\]/.test(s) ? `"${s.replace(/["\\]/g, '\\$&')}"` : s) : s.match(/.{1,11}/gsu)!.map((x) => `=?utf-8?B?${b64(x)}?=`).join('\r\n ')); // in pieces: one may be 75 characters at most

export function createMail(settings: Settings, { timeout = 20_000, verify = true } = {}) {
  const { get } = settings, ready = () => !!get('SMTP_HOST') && !!get('SMTP_FROM');
  return {
    ready,
    /** Sends one message, or throws what went wrong in words. */
    async send(to: string, subject: string, text: string): Promise<void> {
      if (!ready()) throw new UserError(tx('Fill in the mail server and the From address first.'), 409);
      const host = get('SMTP_HOST'), port = settings.num('SMTP_PORT'), from = get('SMTP_FROM'), user = get('SMTP_USER'), at = `${host}:${port}`;
      let sock!: Socket, stop!: (e: Error) => void, safe = settings.on('SMTP_SECURE'), rest = '';
      const broken = new Promise<never>((_, no) => { stop = no; });
      broken.catch(() => {}); // it may break while nothing is being waited for
      const replies: string[] = [];
      let waiting: ((r: string) => void) | null = null;
      const listen = (s: Socket) => {
        sock = s; rest = ''; replies.length = 0; // whatever came before encryption started isn't from the server that was checked
        s.setEncoding('utf8').on('data', (d: string) => {
          rest += d;
          for (let m; (m = /^(?:\d{3}-[^\r\n]*\r?\n)*\d{3}(?: [^\r\n]*)?\r?\n/.exec(rest));) { rest = rest.slice(m[0].length); if (waiting) { const w = waiting; waiting = null; w(m[0]); } else replies.push(m[0]); }
          if (rest.length > 65_536) s.destroy();
        });
        s.on('error', (e: NodeJS.ErrnoException) => stop(new UserError(tx('The mail server {at} can’t be reached ({details}).', { at, details: e.code ?? e.message }), 502)));
        s.on('close', () => stop(new UserError(tx('The mail server {at} hung up.', { at }), 502)));
      };
      const tls = (over?: Socket): Promise<void> => new Promise((ok) => { over?.removeAllListeners('data'); listen(tlsConnect({ ...(over ? { socket: over } : { host, port }), servername: /[a-z]/i.test(host) ? host : undefined, rejectUnauthorized: verify }, ok)); });
      const say = async (line: string | null, ...good: number[]): Promise<string> => {
        if (line !== null) sock.write(`${line}\r\n`);
        const r = replies.shift() ?? await new Promise<string>((ok) => { waiting = ok; });
        if (!good.includes(Number(r.slice(0, 3)))) throw new UserError(tx('The mail server said: {details}', { details: r.trim().split(/\r?\n/).at(-1)!.slice(0, 200) }), 502);
        return r;
      };
      const talk = async (): Promise<void> => {
        if (safe) await tls(); else listen(connect({ host, port }));
        await say(null, 220);
        let can = await say('EHLO nottonight.local', 250);
        if (!safe && /^250[ -]STARTTLS/im.test(can)) { await say('STARTTLS', 220); await tls(sock); safe = true; can = await say('EHLO nottonight.local', 250); }
        if (user) {
          if (!safe) throw new UserError(tx('The mail server {at} offers no encryption, so the password was not sent.', { at }), 409);
          if (/^250[ -]AUTH .*PLAIN/im.test(can)) await say(`AUTH PLAIN ${b64(`\0${user}\0${get('SMTP_PASSWORD')}`)}`, 235);
          else { await say('AUTH LOGIN', 334); await say(b64(user), 334); await say(b64(get('SMTP_PASSWORD')), 235); }
        }
        await say(`MAIL FROM:<${from}>`, 250);
        await say(`RCPT TO:<${clean(to)}>`, 250, 251);
        await say('DATA', 354);
        await say([`From: ${word(get('SMTP_FROM_NAME'))} <${from}>`, `To: <${clean(to)}>`, `Subject: ${word(clean(subject))}`, `Date: ${new Date().toUTCString().replace('GMT', '+0000')}`, `Message-ID: <${randomBytes(12).toString('hex')}@${from.split('@')[1]}>`,
          'MIME-Version: 1.0', 'Content-Type: text/plain; charset=utf-8', 'Content-Transfer-Encoding: base64', 'Auto-Submitted: auto-generated', '', b64(text.replace(/\r?\n/g, '\r\n')).replace(/.{76}/g, '$&\r\n'), '.'].join('\r\n'), 250);
        sock.write('QUIT\r\n');
      };
      const timer = setTimeout(() => stop(new UserError(tx('The mail server {at} didn’t answer in time.', { at }), 502)), timeout);
      try { await Promise.race([talk(), broken]); } finally { clearTimeout(timer); sock?.end(); setTimeout(() => sock?.destroy(), 1000).unref(); }
    },
  };
}
export type Mail = ReturnType<typeof createMail>;

/** NotTonight's own address, for a link in a message. Only known when it runs the tunnel. */
export const appLink = (settings: Settings): string => { const host = settings.on('TUNNEL_ENABLED') && settings.get('APP_HOSTNAME'); return host ? `https://${host}/` : ''; };

/** Tells everyone in ALERT_EMAILS what just went wrong, in their own language. Called from a timer: never throws. */
export async function alertMail(db: DatabaseSync, settings: Settings, mail: Mail, texts: string[]): Promise<void> {
  if (!mail.ready()) return;
  const link = appLink(settings);
  await Promise.all(settings.list('ALERT_EMAILS').map((to) => {
    const [l, l2] = langOf(db.prepare('SELECT lang, locale FROM users WHERE email = ?').get(to) as { lang: string; locale: string } | undefined);
    return inLang(l, l2, () => mail.send(to, texts.length === 1 ? tlog(texts[0]) : tl('NotTonight: {n} things need a look', { n: texts.length }), [...texts.map((x) => tlog(x)), ...(link ? ['', link] : [])].join('\n')))
      .catch((e: Error) => console.log(`An alert could not be emailed: ${e.message}`));
  }));
}
