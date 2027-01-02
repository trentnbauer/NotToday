import { tl } from '../lib/i18n.ts';

/**
 * Escapes untrusted text for safe insertion into HTML content and attributes.
 * Follows DESIGN.md: untrusted text from engines/attackers is never raw HTML.
 */
export function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

/**
 * Escapes and validates URLs used in href attributes (http/https only).
 */
function safeHref(url: string): string {
  const trimmed = url.trim();
  if (!/^https?:\/\//i.test(trimmed)) return '';
  return escapeHtml(trimmed);
}

/**
 * Design tokens mirrored from web/src/styles.css.
 */
export const TOKENS = {
  light: {
    page: '#f4f7f5',
    surface: '#ffffff',
    raised: '#e1eae5',
    text: '#12211b',
    muted: '#4c5f56',
    outline: '#d3ded8',
    line: '#b9c8c0',
    accent: '#0b6b4a',
    on: '#ffffff',
    warn: '#fff3db',
    warnLine: '#e8cf9f',
    warnText: '#7a4b00',
    number: '#8a4b00',
    danger: '#a12b1f',
  },
  dark: {
    page: '#121a16',
    surface: '#1b2620',
    raised: '#26352d',
    text: '#eaf1ed',
    muted: '#a6b8ae',
    outline: '#2b3a33',
    line: '#46594f',
    accent: '#5fd3a2',
    on: '#121a16',
    warn: '#33270f',
    warnLine: '#5a4720',
    warnText: '#f3c47a',
    number: '#ffc670',
    danger: '#ff9c8f',
  },
} as const;

const SANS = "'Hanken Grotesk', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif";
const MONO = "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";

const LOGO_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="28" height="28" role="img" aria-label="NotToday" style="display:block;border:0;">
  <rect width="32" height="32" rx="7" fill="#14171a"/>
  <path d="M16 2.4L18.6 6.1L22.8 4.2L23.2 8.8L27.8 9.2L25.9 13.4L29.6 16L25.9 18.6L27.8 22.8L23.2 23.2L22.8 27.8L18.6 25.9L16 29.6L13.4 25.9L9.2 27.8L8.8 23.2L4.2 22.8L6.1 18.6L2.4 16L6.1 13.4L4.2 9.2L8.8 8.8L9.2 4.2L13.4 6.1z" fill="#f3b13f" stroke="#f3b13f" stroke-linejoin="round"/>
  <rect x="9.5" y="13.8" width="13" height="4.4" rx="1" fill="#14171a"/>
</svg>`;

export interface LayoutOptions {
  title: string;
  preheader: string;
  eyebrow: string;
  heading: string;
  subtitle?: string;
  bodyHtml: string;
  actionUrl?: string;
  actionLabel?: string;
  footerNote?: string;
  lang?: string;
}

/**
 * Shared flat, line-separated NotToday email shell.
 * Supports light mode by default and automatic dark mode via prefers-color-scheme.
 */
export function renderEmailLayout(opts: LayoutOptions): string {
  const l = TOKENS.light;
  const d = TOKENS.dark;
  const lang = escapeHtml(opts.lang || 'en');
  const title = escapeHtml(opts.title);
  const preheader = escapeHtml(opts.preheader);
  const eyebrow = escapeHtml(opts.eyebrow);
  const heading = escapeHtml(opts.heading);
  const subtitleHtml = opts.subtitle
    ? `<p class="nt-muted" style="margin:8px 0 0;font-family:${SANS};font-size:15px;line-height:1.45;color:${l.muted};">${escapeHtml(opts.subtitle)}</p>`
    : '';
  const href = opts.actionUrl ? safeHref(opts.actionUrl) : '';
  const buttonHtml = href
    ? `<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:24px 0 4px;">
        <tr>
          <td class="nt-btn" align="center" bgcolor="${l.text}" style="border-radius:22px;background-color:${l.text};">
            <a class="nt-btn-link" href="${href}" style="display:inline-block;padding:12px 24px;font-family:${SANS};font-size:15px;font-weight:600;line-height:20px;color:${l.on};text-decoration:none;border-radius:22px;">
              ${escapeHtml(opts.actionLabel || tl('Open NotToday'))}
            </a>
          </td>
        </tr>
      </table>`
    : '';
  const footerNote = escapeHtml(
    opts.footerNote || tl('Sent automatically by your NotToday server.'),
  );

  return `<!DOCTYPE html>
<html lang="${lang}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <meta name="supported-color-schemes" content="light dark">
  <title>${title}</title>
  <style>
    :root { color-scheme: light dark; supported-color-schemes: light dark; }
    @media (prefers-color-scheme: dark) {
      .nt-page { background-color: ${d.page} !important; }
      .nt-surface { background-color: ${d.surface} !important; border-color: ${d.outline} !important; }
      .nt-text { color: ${d.text} !important; }
      .nt-muted { color: ${d.muted} !important; }
      .nt-line { border-color: ${d.line} !important; }
      .nt-outline { border-color: ${d.outline} !important; }
      .nt-accent { color: ${d.accent} !important; }
      .nt-number { color: ${d.number} !important; }
      .nt-warn-box { background-color: ${d.warn} !important; border-color: ${d.warnLine} !important; }
      .nt-warn-text { color: ${d.warnText} !important; }
      .nt-btn { background-color: ${d.text} !important; }
      .nt-btn-link { color: ${d.on} !important; }
      .nt-raised { background-color: ${d.raised} !important; }
    }
    @media only screen and (max-width: 600px) {
      .nt-wrap { padding: 16px 12px !important; }
      .nt-pad { padding: 24px 20px !important; }
      .nt-h1 { font-size: 24px !important; }
      .nt-kpi { display: block !important; width: 100% !important; padding: 12px 0 !important; border-right: 0 !important; border-bottom: 1px solid ${l.outline}; }
    }
  </style>
</head>
<body class="nt-page" style="margin:0;padding:0;background-color:${l.page};color:${l.text};font-family:${SANS};-webkit-font-smoothing:antialiased;">
  <div style="display:none;font-size:1px;line-height:1px;max-height:0;max-width:0;opacity:0;overflow:hidden;mso-hide:all;">
    ${preheader}&nbsp;&#8204;&nbsp;&#8204;&nbsp;&#8204;&nbsp;&#8204;&nbsp;&#8204;
  </div>
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="nt-page" style="background-color:${l.page};">
    <tr>
      <td align="center" class="nt-wrap" style="padding:32px 16px;">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:580px;">
          <!-- Brand Header -->
          <tr>
            <td style="padding:0 4px 18px;">
              <table role="presentation" cellpadding="0" cellspacing="0" border="0">
                <tr>
                  <td style="vertical-align:middle;padding-right:10px;">
                    ${LOGO_SVG}
                  </td>
                  <td class="nt-text" style="vertical-align:middle;font-family:${SANS};font-size:18px;font-weight:700;letter-spacing:-0.02em;color:${l.text};">
                    NotToday
                  </td>
                </tr>
              </table>
            </td>
          </tr>
          <!-- Main Surface -->
          <tr>
            <td class="nt-surface nt-pad" style="background-color:${l.surface};border:1px solid ${l.outline};border-radius:16px;padding:32px 32px 28px;">
              <p class="nt-accent" style="margin:0 0 8px;font-family:${MONO};font-size:12px;font-weight:400;letter-spacing:0.04em;text-transform:uppercase;color:${l.accent};">
                ${eyebrow}
              </p>
              <h1 class="nt-text nt-h1" style="margin:0;font-family:${SANS};font-size:28px;font-weight:600;line-height:1.18;letter-spacing:-0.02em;color:${l.text};">
                ${heading}
              </h1>
              ${subtitleHtml}
              <div class="nt-line" style="margin:20px 0;border-top:1px solid ${l.line};font-size:0;line-height:0;">&nbsp;</div>
              ${opts.bodyHtml}
              ${buttonHtml}
            </td>
          </tr>
          <!-- Footer -->
          <tr>
            <td style="padding:18px 4px 0;">
              <p class="nt-muted" style="margin:0;font-family:${SANS};font-size:13px;line-height:1.45;color:${l.muted};">
                ${footerNote}
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>`;
}

export interface AlertEmailInput {
  subject: string;
  items: string[];
  link?: string;
  lang?: string;
}

/**
 * Renders the HTML alert notification email using NotToday's --warn attention palette.
 */
export function renderAlertEmail(input: AlertEmailInput): string {
  const l = TOKENS.light;
  const count = input.items.length;
  const heading =
    count === 1
      ? input.items[0]
      : tl('NotToday: {n} things need a look', { n: count });

  const itemsHtml = input.items
    .map((item, idx) => {
      const topBorder = idx > 0 ? `border-top:1px solid ${l.warnLine};` : '';
      return `<tr>
        <td class="nt-warn-text nt-warn-box" style="padding:12px 16px;${topBorder}font-family:${SANS};font-size:15px;line-height:1.45;color:${l.warnText};font-weight:500;">
          &#9888;&nbsp;&nbsp;${escapeHtml(item)}
        </td>
      </tr>`;
    })
    .join('\n');

  const bodyHtml = `
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="nt-warn-box" style="background-color:${l.warn};border:1px solid ${l.warnLine};border-radius:12px;">
      ${itemsHtml}
    </table>
    <p class="nt-muted" style="margin:18px 0 0;font-family:${SANS};font-size:14px;line-height:1.5;color:${l.muted};">
      ${escapeHtml(
        count === 1
          ? tl('Review this alert in NotToday to check server status and recent activity.')
          : tl('Review these alerts in NotToday to check server status and recent activity.'),
      )}
    </p>`;

  return renderEmailLayout({
    title: input.subject,
    preheader: input.items.join(' · '),
    eyebrow: tl('Alert'),
    heading,
    subtitle:
      count === 1
        ? tl('One issue needs your attention.')
        : tl('{n} issues need your attention.', { n: count }),
    bodyHtml,
    actionUrl: input.link,
    actionLabel: tl('Open NotToday'),
    lang: input.lang,
  });
}

export interface NamedCount {
  name: string;
  count: string;
}

export interface ServerStopRow {
  name: string;
  value: string;
  muted?: boolean;
}

export interface WeeklyEmailData {
  subject: string;
  from: string;
  to: string;
  attackersCaught: string;
  attackersBefore?: string;
  blockedNow: string;
  honeypot?: {
    visits: string;
    commands: string;
  };
  countries: NamedCount[];
  reasons: NamedCount[];
  servers: ServerStopRow[];
  unusual: string[];
  link?: string;
  lang?: string;
}

function renderKeyValueSection(heading: string, rows: NamedCount[], valueClass = 'nt-number'): string {
  const l = TOKENS.light;
  if (rows.length === 0) return '';
  const valueColor = valueClass === 'nt-accent' ? l.accent : l.number;
  const rowsHtml = rows
    .map(
      (r) => `<tr>
        <td class="nt-text nt-outline" style="padding:9px 0;border-bottom:1px solid ${l.outline};font-family:${SANS};font-size:15px;line-height:1.4;color:${l.text};">
          ${escapeHtml(r.name)}
        </td>
        <td align="right" class="${valueClass} nt-outline" style="padding:9px 0 9px 12px;border-bottom:1px solid ${l.outline};font-family:${MONO};font-size:14px;line-height:1.4;color:${valueColor};white-space:nowrap;">
          ${escapeHtml(r.count)}
        </td>
      </tr>`,
    )
    .join('\n');

  return `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:24px 0 0;">
    <tr>
      <td colspan="2" class="nt-text" style="padding:0 0 8px;font-family:${SANS};font-size:15px;font-weight:600;letter-spacing:-0.01em;color:${l.text};">
        ${escapeHtml(heading)}
      </td>
    </tr>
    ${rowsHtml}
  </table>`;
}

/**
 * Renders the HTML weekly summary email matching NotToday's flat green/amber theme.
 */
export function renderWeeklyEmail(data: WeeklyEmailData): string {
  const l = TOKENS.light;

  const honeypotCell = data.honeypot
    ? `<td class="nt-kpi nt-outline" valign="top" style="padding:0 0 0 16px;border-left:1px solid ${l.outline};width:33.3%;">
        <div class="nt-muted" style="font-family:${SANS};font-size:13px;line-height:1.35;color:${l.muted};">${escapeHtml(tl('Honeypot'))}</div>
        <div class="nt-number" style="margin-top:4px;font-family:${MONO};font-size:24px;font-weight:600;line-height:1.15;color:${l.number};">${escapeHtml(data.honeypot.visits)}</div>
        <div class="nt-muted" style="margin-top:3px;font-family:${SANS};font-size:12px;line-height:1.3;color:${l.muted};">${escapeHtml(tl('{n} commands', { n: data.honeypot.commands }))}</div>
      </td>`
    : '';

  const colWidth = data.honeypot ? '33.3%' : '50%';
  const beforeNote = data.attackersBefore
    ? `<div class="nt-muted" style="margin-top:3px;font-family:${SANS};font-size:12px;line-height:1.3;color:${l.muted};">${escapeHtml(tl('Week before: {n}', { n: data.attackersBefore }))}</div>`
    : '';

  const kpiHtml = `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 8px;">
    <tr>
      <td class="nt-kpi" valign="top" style="padding:0 16px 0 0;width:${colWidth};">
        <div class="nt-muted" style="font-family:${SANS};font-size:13px;line-height:1.35;color:${l.muted};">${escapeHtml(tl('Attackers caught'))}</div>
        <div class="nt-number" style="margin-top:4px;font-family:${MONO};font-size:24px;font-weight:600;line-height:1.15;color:${l.number};">${escapeHtml(data.attackersCaught)}</div>
        ${beforeNote}
      </td>
      <td class="nt-kpi nt-outline" valign="top" style="padding:0 ${data.honeypot ? '16px' : '0'} 0 16px;border-left:1px solid ${l.outline};width:${colWidth};">
        <div class="nt-muted" style="font-family:${SANS};font-size:13px;line-height:1.35;color:${l.muted};">${escapeHtml(tl('Blocked right now'))}</div>
        <div class="nt-accent" style="margin-top:4px;font-family:${MONO};font-size:24px;font-weight:600;line-height:1.15;color:${l.accent};">${escapeHtml(data.blockedNow)}</div>
      </td>
      ${honeypotCell}
    </tr>
  </table>`;

  const countriesHtml = renderKeyValueSection(tl('Where they came from'), data.countries, 'nt-number');
  const reasonsHtml = renderKeyValueSection(tl('What they tried'), data.reasons, 'nt-number');

  const serversHtml =
    data.servers.length > 0
      ? `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:24px 0 0;">
          <tr>
            <td colspan="2" class="nt-text" style="padding:0 0 8px;font-family:${SANS};font-size:15px;font-weight:600;letter-spacing:-0.01em;color:${l.text};">
              ${escapeHtml(tl('Connections stopped'))}
            </td>
          </tr>
          ${data.servers
            .map(
              (s) => `<tr>
                <td class="nt-text nt-outline" style="padding:9px 0;border-bottom:1px solid ${l.outline};font-family:${SANS};font-size:15px;line-height:1.4;color:${l.text};">
                  ${escapeHtml(s.name)}
                </td>
                <td align="right" class="${s.muted ? 'nt-muted' : 'nt-accent'} nt-outline" style="padding:9px 0 9px 12px;border-bottom:1px solid ${l.outline};font-family:${s.muted ? SANS : MONO};font-size:${s.muted ? '13px' : '14px'};line-height:1.4;color:${s.muted ? l.muted : l.accent};">
                  ${escapeHtml(s.value)}
                </td>
              </tr>`,
            )
            .join('\n')}
        </table>`
      : '';

  const unusualHtml =
    data.unusual.length > 0
      ? `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="nt-warn-box" style="margin:24px 0 0;background-color:${l.warn};border:1px solid ${l.warnLine};border-radius:12px;">
          <tr>
            <td class="nt-warn-text" style="padding:14px 16px 6px;font-family:${SANS};font-size:14px;font-weight:600;color:${l.warnText};">
              ${escapeHtml(tl('Unusual this week'))}
            </td>
          </tr>
          ${data.unusual
            .map(
              (item) => `<tr>
                <td class="nt-warn-text" style="padding:4px 16px 10px;font-family:${SANS};font-size:14px;line-height:1.45;color:${l.warnText};">
                  &#8226;&nbsp;&nbsp;${escapeHtml(item)}
                </td>
              </tr>`,
            )
            .join('\n')}
        </table>`
      : `<div class="nt-line" style="margin:24px 0 0;padding-top:16px;border-top:1px solid ${l.line};">
          <div class="nt-text" style="font-family:${SANS};font-size:15px;font-weight:600;color:${l.text};">${escapeHtml(tl('Unusual this week'))}</div>
          <p class="nt-muted" style="margin:6px 0 0;font-family:${SANS};font-size:14px;line-height:1.45;color:${l.muted};">${escapeHtml(tl('Nothing'))}</p>
        </div>`;

  return renderEmailLayout({
    title: data.subject,
    preheader: tl('Attackers caught: {n} · Blocked right now: {b}', {
      n: data.attackersCaught,
      b: data.blockedNow,
    }),
    eyebrow: tl('Weekly summary'),
    heading: tl('Your servers from {from} to {to}', {
      from: data.from,
      to: data.to,
    }),
    bodyHtml: `${kpiHtml}${countriesHtml}${reasonsHtml}${serversHtml}${unusualHtml}`,
    actionUrl: data.link,
    actionLabel: tl('Open NotToday'),
    lang: data.lang,
  });
}

/**
 * Wraps plain text (such as a test email) in the NotToday HTML layout.
 */
export function renderPlainEmail(subject: string, text: string, link?: string, lang?: string): string {
  const l = TOKENS.light;
  const paragraphs = text
    .split(/\n{2,}/)
    .map((p) => p.trim())
    .filter(Boolean)
    .map(
      (p) =>
        `<p class="nt-text" style="margin:0 0 12px;font-family:${SANS};font-size:15px;line-height:1.5;color:${l.text};">${escapeHtml(p).replaceAll('\n', '<br>')}</p>`,
    )
    .join('\n');

  return renderEmailLayout({
    title: subject,
    preheader: text.replace(/\s+/g, ' ').slice(0, 140),
    eyebrow: tl('Notification'),
    heading: subject,
    bodyHtml: paragraphs,
    actionUrl: link,
    actionLabel: tl('Open NotToday'),
    lang,
  });
}