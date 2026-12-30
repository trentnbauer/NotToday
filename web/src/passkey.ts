// Asking the browser for a passkey. The server speaks base64url, the browser wants bytes.
import { tl } from '../../lib/i18n.ts';
import { api } from './ui.ts';

const bytes = (s: string): Uint8Array<ArrayBuffer> => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const text = (b: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
type Ref = { type: 'public-key'; id: string };
const refs = (l: Ref[]) => l.map((x) => ({ ...x, id: bytes(x.id) }));
/** Passkeys only work over https, or on this machine. */
export const canPasskey = () => isSecureContext && 'PublicKeyCredential' in window;
const said = (e: unknown): Error => ((e as Error).name === 'NotAllowedError' ? new Error(tl('Cancelled, or the passkey didn’t answer in time.')) : (e as Error).name === 'InvalidStateError' ? new Error(tl('This device already has a passkey here.')) : e as Error);

export async function usePasskey(ticket?: string): Promise<void> {
  const q = await api<{ challenge: string; rpId: string; userVerification: 'required'; allowCredentials: Ref[] }>('/api/login/passkey/start', { ticket });
  let c: PublicKeyCredential;
  try { c = await navigator.credentials.get({ publicKey: { ...q, challenge: bytes(q.challenge), allowCredentials: refs(q.allowCredentials) } }) as PublicKeyCredential; } catch (e) { throw said(e); }
  const r = c.response as AuthenticatorAssertionResponse;
  await api('/api/login/passkey', { id: c.id, clientDataJSON: text(r.clientDataJSON), authenticatorData: text(r.authenticatorData), signature: text(r.signature) });
}
export async function newPasskey(): Promise<Record<string, string>> {
  const q = await api<Omit<PublicKeyCredentialCreationOptions, 'challenge' | 'user' | 'excludeCredentials'> & { challenge: string; user: { id: string; name: string; displayName: string }; excludeCredentials: Ref[] }>('/api/me/passkeys/start', {});
  let c: PublicKeyCredential;
  try { c = await navigator.credentials.create({ publicKey: { ...q, challenge: bytes(q.challenge), user: { ...q.user, id: bytes(q.user.id) }, excludeCredentials: refs(q.excludeCredentials) } }) as PublicKeyCredential; } catch (e) { throw said(e); }
  const r = c.response as AuthenticatorAttestationResponse;
  return { id: c.id, clientDataJSON: text(r.clientDataJSON), authenticatorData: text(r.getAuthenticatorData()), publicKey: text(r.getPublicKey()!) };
}
