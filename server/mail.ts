import { randomBytes } from 'node:crypto';
import { connect, type Socket } from 'node:net';
import { connect as tlsConnect } from 'node:tls';
import type { DatabaseSync } from 'node:sqlite';
import { inLang, langOf, tl, tlog, tx } from '../lib/i18n.ts';
import { UserError } from './bans.ts';
import { renderAlertEmail, renderPlainEmail } from './mail-templates.ts';
import type { Settings } from './settings.ts';

const clean = (s: string) => s.replace(/[\r\n]+/g, ' ').trim();
const word = (s: string) =>
  /^[\x20-\x7e]*$/.test(s)
    ? s
    : `=?UTF-8?B?${Buffer.from(s, 'utf8').toString('base64')}?=`;
const wrapBase64 = (s: string) =>
  Buffer.from(s, 'utf8').toString('base64').match(/.{1,76}/g)?.join('\r\n') ?? '';

function encodeMimeBody(boundary: string, text: string, html?: string): string {
  if (!html) {
    return [
      'Content-Type: text/plain; charset=utf-8',
      'Content-Transfer-Encoding: base64',
      '',
      wrapBase64(text),
    ].join('\r\n');
  }

  return [
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
    '',
    `--${boundary}`,
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: base64',
    '',
    wrapBase64(text),
    '',
    `--${boundary}`,
    'Content-Type: text/html; charset=utf-8',
    'Content-Transfer-Encoding: base64',
    '',
    wrapBase64(html),
    '',
    `--${boundary}--`,
  ].join('\r\n');
}

export function createMail(settings: Settings, { timeout = 20_000, verify = true } = {}) {
  const get = (k: string) => settings.get(k)?.trim() || '';
  const ready = () => !!get('SMTP_HOST') && !!get('SMTP_FROM');

  async function send(to: string, subject: string, text: string, html?: string): Promise<void> {
    if (!ready()) throw new UserError(tx('Mail is not set up'));
    const host = get('SMTP_HOST');
    const port = Number(get('SMTP_PORT')) || (get('SMTP_SECURE') === 'true' ? 465 : 587);
    const from = clean(get('SMTP_FROM'));
    const fromName = get('SMTP_FROM_NAME');
    const user = get('SMTP_USER');
    const pass = get('SMTP_PASSWORD');
    const implicitTls = get('SMTP_SECURE') === 'true';

    let socket: Socket = implicitTls
      ? tlsConnect({ host, port, servername: host, rejectUnauthorized: verify })
      : connect({ host, port });
    socket.setTimeout(timeout);

    let buf = '';
    const readReply = (): Promise<{ code: number; lines: string[] }> =>
      new Promise((resolve, reject) => {
        const lines: string[] = [];
        const onError = (e: Error) => {
          cleanup();
          reject(e);
        };
        const onTimeout = () => onError(new Error('SMTP timeout'));
        const onData = (chunk: Buffer) => {
          buf += chunk.toString('utf8');
          let idx: number;
          while ((idx = buf.indexOf('\r\n')) !== -1) {
            const line = buf.slice(0, idx);
            buf = buf.slice(idx + 2);
            lines.push(line);
            if (/^\d{3} /.test(line)) {
              cleanup();
              resolve({ code: Number(line.slice(0, 3)), lines });
              return;
            }
          }
        };
        const cleanup = () => {
          socket.off('data', onData);
          socket.off('error', onError);
          socket.off('timeout', onTimeout);
        };
        socket.on('data', onData);
        socket.on('error', onError);
        socket.on('timeout', onTimeout);
      });

    const cmd = async (line: string, ok: number[]) => {
      socket.write(`${line}\r\n`);
      const res = await readReply();
      if (!ok.includes(res.code)) {
        throw new Error(`SMTP ${res.code}: ${res.lines.join(' ')}`);
      }
      return res;
    };

    try {
      const greeting = await readReply();
      if (greeting.code !== 220) throw new Error(`SMTP ${greeting.code}`);

      let ehlo = await cmd('EHLO nottoday.local', [250]);
      let encrypted = implicitTls;

      if (!encrypted && ehlo.lines.some((l) => /STARTTLS/i.test(l))) {
        await cmd('STARTTLS', [220]);
        socket = tlsConnect({ socket, servername: host, rejectUnauthorized: verify });
        socket.setTimeout(timeout);
        encrypted = true;
        ehlo = await cmd('EHLO nottoday.local', [250]);
      }

      if (user && pass) {
        if (!encrypted) throw new Error('Refusing SMTP auth over unencrypted connection');
        const caps = ehlo.lines.join(' ').toUpperCase();
        if (caps.includes('PLAIN')) {
          const token = Buffer.from(`\0${user}\0${pass}`, 'utf8').toString('base64');
          await cmd(`AUTH PLAIN ${token}`, [235]);
        } else {
          await cmd('AUTH LOGIN', [334]);
          await cmd(Buffer.from(user, 'utf8').toString('base64'), [334]);
          await cmd(Buffer.from(pass, 'utf8').toString('base64'), [235]);
        }
      }

      await cmd(`MAIL FROM:<${from}>`, [250]);
      await cmd(`RCPT TO:<${clean(to)}>`, [250, 251]);
      await cmd('DATA', [354]);

      const domain = from.includes('@') ? from.split('@')[1] : 'nottoday.local';
      const boundary = `nt_${randomBytes(12).toString('hex')}`;
      const fromHeader = fromName ? `${word(fromName)} <${from}>` : `<${from}>`;
      const renderedHtml = html ?? renderPlainEmail(clean(subject), text, appLink(settings) || undefined);

      const message = [
        `From: ${fromHeader}`,
        `To: <${clean(to)}>`,
        `Subject: ${word(clean(subject))}`,
        `Date: ${new Date().toUTCString()}`,
        `Message-ID: <${randomBytes(16).toString('hex')}@${domain}>`,
        'MIME-Version: 1.0',
        'Auto-Submitted: auto-generated',
        encodeMimeBody(boundary, text, renderedHtml),
      ]
        .join('\r\n')
        .replace(/^\./gm, '..');

      await cmd(`${message}\r\n.`, [250]);
      await cmd('QUIT', [221]).catch(() => {});
    } finally {
      socket.destroy();
    }
  }

  return { ready, send };
}

export type Mail = ReturnType<typeof createMail>;

export const appLink = (settings: Settings): string => {
  const enabled = settings.get('TUNNEL_ENABLED') === 'true';
  const host = settings.get('APP_HOSTNAME')?.trim();
  return enabled && host ? `https://${host}/` : '';
};

export async function alertMail(
  db: DatabaseSync,
  settings: Settings,
  mail: Mail,
  texts: string[],
): Promise<void> {
  if (!mail.ready() || texts.length === 0) return;
  const recipients = settings.list('ALERT_EMAILS');
  const link = appLink(settings);

  for (const to of recipients) {
    const row = db
      .prepare('SELECT lang, locale FROM users WHERE lower(email) = lower(?)')
      .get(to) as { lang?: string; locale?: string } | undefined;
    const [lang, userLocale] = langOf(row);

    await inLang(lang, userLocale, async () => {
      const items = texts.map((x) => tlog(x));
      const subject =
        texts.length === 1
          ? items[0]
          : tl('NotToday: {n} things need a look', { n: texts.length });
      const text = [...items, ...(link ? ['', link] : [])].join('\n');
      const html = renderAlertEmail({
        subject,
        items,
        link: link || undefined,
        lang,
      });
      await mail.send(to, subject, text, html);
    }).catch((e: Error) => console.log(`An alert could not be emailed: ${e.message}`));
  }
}