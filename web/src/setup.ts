// Adding a server: what does the blocking, the settings that needs, and then the two files that start it.
import { envLine } from '../../lib/envline.ts';
import { tl } from '../../lib/i18n.ts';
import { saveFile } from './ui.ts';
import { button, change, dialog, field, h, here, type Kid, KINDS, select, type Server, toast } from './ui.ts';

/** `ok` is what the blocker itself accepts, written for the pattern of a text box. */
type Ask = { name: string; label: () => string; hint: () => string; ok?: string; optional?: boolean };
const HTTPS = String.raw`https:\/\/[^\/\s]+\/?`, PRINT = '[0-9A-Fa-f:]{64,95}';
const fingerprint = (name: string): Ask => ({ name, ok: PRINT, optional: true, label: () => tl('Certificate fingerprint (optional)'), hint: () => tl('The SHA-256 fingerprint. Only leave it out when the certificate is trusted everywhere.') });
/** What each blocker needs besides NotToday's own two lines. The names are those in its file in blockers/. */
export const ASKS: Record<Server['kind'], Ask[]> = {
  linux: [
    { name: 'BLOCKER_IMAGE', optional: true, label: () => tl('Blocker image (optional)'), hint: () => tl('Docker image to run; leave empty to use the default image.') },
  ],
  cloudflare: [
    { name: 'CLOUDFLARE_API_TOKEN', label: () => tl('API token'), hint: () => tl('Make one of its own at Cloudflare. The guide lists the permissions.') },
    { name: 'CLOUDFLARE_ACCOUNT_ID', ok: '[0-9a-fA-F]{32}', label: () => tl('Account ID'), hint: () => tl('The 32 letters and digits after dash.cloudflare.com/ in the dashboard’s address.') },
    { name: 'CLOUDFLARE_DOMAINS', ok: String.raw`[a-zA-Z0-9.,;\s\-]+`, label: () => tl('Domains'), hint: () => tl('With commas between them, such as example.com, example.org.') },
  ],
  proxmox: [
    { name: 'PROXMOX_URL', ok: HTTPS, label: () => tl('Address of a Proxmox host'), hint: () => tl('Such as https://192.0.2.20:8006.') },
    { name: 'PROXMOX_TOKEN_ID', ok: String.raw`[^\s@!]+@[^\s@!]+![\w.\-]+`, label: () => tl('Token ID'), hint: () => tl('Such as nottoday@pve!blocker.') },
    { name: 'PROXMOX_TOKEN_SECRET', label: () => tl('Token secret'), hint: () => tl('Proxmox shows it once, when you make the token.') },
    fingerprint('PROXMOX_FINGERPRINT'),
  ],
  unifi: [
    { name: 'UNIFI_URL', ok: HTTPS, label: () => tl('Address of the UniFi console'), hint: () => tl('Such as https://192.0.2.1.') },
    { name: 'UNIFI_API_KEY', label: () => tl('API key'), hint: () => tl('Made in UniFi Network, under Integrations.') },
    { name: 'UNIFI_SITE', optional: true, label: () => tl('Site (optional)'), hint: () => tl('Its name, only when the console has more than one.') },
    fingerprint('UNIFI_FINGERPRINT'),
  ],
  routeros: [
    { name: 'ROUTEROS_URL', ok: HTTPS, label: () => tl('Address of the MikroTik router'), hint: () => tl('The RouterOS HTTPS REST API address.') },
    { name: 'ROUTEROS_USER', label: () => tl('API user'), hint: () => tl('A dedicated RouterOS user with REST API read and write access.') },
    { name: 'ROUTEROS_PASSWORD', label: () => tl('API password'), hint: () => tl('The password for the dedicated RouterOS user.') },
    fingerprint('ROUTEROS_FINGERPRINT'),
    { name: 'ROUTEROS_LIST', optional: true, label: () => tl('Address list (optional)'), hint: () => tl('The dedicated RouterOS address-list name; defaults to nottoday.') },
  ],
  opnsense: [
    { name: 'OPNSENSE_URL', ok: HTTPS, label: () => tl('Address of the OPNsense firewall'), hint: () => tl('The OPNsense HTTPS API address.') },
    { name: 'OPNSENSE_API_KEY', label: () => tl('API key'), hint: () => tl('The OPNsense API key.') },
    { name: 'OPNSENSE_API_SECRET', label: () => tl('API secret'), hint: () => tl('The OPNsense API secret.') },
    fingerprint('OPNSENSE_FINGERPRINT'),
    { name: 'OPNSENSE_ALIAS', optional: true, label: () => tl('Alias name (optional)'), hint: () => tl('The dedicated External alias; defaults to NOTTODAY.') },
  ],
  pfsense: [
    { name: 'PFSENSE_URL', ok: HTTPS, label: () => tl('Address of the pfSense firewall'), hint: () => tl('The pfSense HTTPS API address.') },
    { name: 'PFSENSE_API_KEY', label: () => tl('API key'), hint: () => tl('The API key from pfSense-pkg-RESTAPI v2.') },
    fingerprint('PFSENSE_FINGERPRINT'),
    { name: 'PFSENSE_ALIAS', optional: true, label: () => tl('Alias name (optional)'), hint: () => tl('The dedicated Network alias; defaults to NOTTODAY.') },
  ],
};
/** The .env file. Settings left empty are left out. */
export const envText = (values: [string, string][]): string => values.map(([k, v]) => [k, v.trim()]).filter(([, v]) => v).map(([k, v]) => `${envLine(k, v)}\n`).join('');

const GUIDE: Record<Server['kind'], string> = { linux: 'add-a-server', cloudflare: 'websites-behind-cloudflare', proxmox: 'every-machine-on-proxmox-ve', unifi: 'your-whole-network-at-a-unifi-gateway', routeros: 'your-whole-network-at-a-mikrotik-routeros-router', opnsense: 'your-whole-network-at-an-opnsense-firewall', pfsense: 'your-whole-network-at-a-pfsense-firewall' };
const guide = (kind: Server['kind']) => h('a', { href: `https://github.com/trentnbauer/NotToday/wiki/Blocking#${GUIDE[kind]}`, target: '_blank', rel: 'noreferrer' }, tl('Read the guide'));

/** A file to copy or download. */
function fileBox(title: string, text: string, saveAs: string): Kid {
  const box = h('pre', { class: 'file', tabindex: 0, 'aria-label': title }, text);
  // Not navigator.clipboard: browsers only have that on https, and many people open NotToday over http at home.
  const copy = () => { getSelection()!.selectAllChildren(box); toast(document.execCommand('copy') ? tl('Copied') : tl('The browser didn’t allow copying. The text is selected, so copy it yourself.')); };
  return h('section', {}, h('h3', {}, title), box, h('div', { class: 'row' }, button(tl('Copy'), copy, 'sm'), button(tl('Download'), () => saveFile(saveAs, new Blob([text], { type: 'text/plain' })), 'sm')));
}

export function addServer(): void {
  const name = h('input', { required: true, maxlength: 60, autofocus: true, autocomplete: 'off' }), kind = select({}, Object.entries(KINDS).map(([k, t]): [string, string] => [k, t()]), 'linux');
  dialog(tl('Add a server'), [h('p', { class: 'muted' }, tl('It starts in test mode with nothing shared to it, so it blocks nobody yet.')), field(tl('Name'), name), field(tl('What does the blocking'), kind)], { text: tl('Next'), cls: 'primary', ok: async () => askSettings(name.value.trim(), kind.value as Server['kind']) });
}

function askSettings(name: string, kind: Server['kind']): void {
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname); // that is another machine, seen from there
  const asks: Ask[] = [{ name: 'NOTTODAY_URL', ok: String.raw`https?:\/\/[^\/\s]\S*`, label: () => tl('Address of NotToday'), hint: () => tl('As the machine that runs the blocker reaches it, such as http://192.0.2.10:3010.') }, ...ASKS[kind]];
  const inputs = asks.map((a, i) => h('input', { name: a.name, required: !a.optional, pattern: a.ok && String.raw`\s*(${a.ok})\s*`, title: a.hint(), autofocus: i === 0, autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', value: i === 0 && !local ? here() : null }));
  dialog(tl('Settings for {server}', { server: name }), [
    h('p', { class: 'muted' }, kind === 'linux' ? tl('The blocker only needs to know where NotToday is.') : tl('NotToday puts these in the .env file for you. It doesn’t keep them.'), ' ', guide(kind)),
    ...asks.map((a, i) => field(a.label(), h('div', {}, inputs[i], h('p', { class: 'muted small' }, a.hint(), ' ', h('span', { class: 'mono' }, a.name))))),
  ], { text: tl('Add and make the files'), cls: 'primary', ok: async () => {
    const { key, compose } = await change<{ key: string; compose: string }>('/api/servers/add', { name, kind });
    const [[, url], ...rest] = inputs.map((x): [string, string] => [x.name, x.value]), file = `${kind}.yaml`;
    dialog(tl('Start the blocker for {server}', { server: name }), [
      h('p', { class: 'muted' }, tl('Save these two files in one folder on the machine that runs the blocker. Do it now: the key in .env is shown only once.')),
      fileBox('.env', envText([['NOTTODAY_URL', url], ['NOTTODAY_KEY', key], ...rest]), 'nottoday.env'),
      h('p', { class: 'muted small' }, tl('Browsers can’t download a file called .env, so rename nottoday.env to .env. It holds secrets: keep it private.')),
      fileBox(file, compose, file),
      h('p', {}, tl('Then run this in that folder:')), h('pre', { tabindex: 0 }, `docker compose -f ${file} up -d`),
    ]);
  } });
}
