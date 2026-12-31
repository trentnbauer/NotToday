# Cloudflare tunnel

A tunnel lets you open NotTonight from anywhere without opening a port at home. Cloudflare Access puts a login in front of it, before anyone reaches NotTonight.

You need a domain on Cloudflare. Everything else is done under *Settings → Cloudflare tunnel*.

## Let NotTonight set it up

1. Add an account with your email under *Settings → People*, if you haven't yet. Access lets in the people listed there.
2. Open Cloudflare's *Zero Trust* page once and choose a team name, if you never did.
3. [Make an API token](https://dash.cloudflare.com/profile/api-tokens) with these permissions:

   | Scope | Permission | Level |
   |---|---|---|
   | Account | Cloudflare Tunnel | Edit |
   | Account | Access: Apps and Policies | Edit |
   | Account | Access: Organizations, Identity Providers, and Groups | Read |
   | Zone | DNS | Edit |
   | Zone | Zone | Read |

4. Enter the token, your account ID (in the dashboard's address, after `dash.cloudflare.com/`) and the address you want, tick *Run the tunnel*, and save.

NotTonight makes the login first and the address last, so it is never open without the login. When you add, change or remove someone under *People*, Access follows. It only changes what it made itself. If something of yours is in the way, it stops and says so.

`/api/v1` has no Access login, because blockers and other apps can't sign in there. NotTonight checks their key.

## Use a tunnel you made yourself

Put its token under *Or a tunnel you made yourself*, and send its address to `http://127.0.0.1:3000` in the Cloudflare dashboard. If you put Access in front, fill in the team domain and the application's audience tag. NotTonight then also refuses visits that Access didn't let in, except on `/api/v1`.

## Good to know

- Whoever Access lets in is signed in with that email, without a second login.
- NotTonight checks Access's signature on every visit. If it can't, nobody gets in through the tunnel. From home it keeps working.
- Turn off *Cloudflare Access in front* only if you want the sign-in page open to anyone. Set up a second step first.
- `TUNNEL_DISABLE=true` in `.env` keeps the tunnel off.
- Blocked addresses can still reach the tunnel: visitors arrive from Cloudflare, so a server's firewall never sees them. The [Cloudflare blocker](Blocking#websites-behind-cloudflare) stops them.

Every change is tested with a real tunnel from Cloudflare, including that visits without Access's signature are refused. Setting up through the API is tested against a pretend account only.
