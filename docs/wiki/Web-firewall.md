# Web firewall

CrowdSec's web firewall (AppSec) looks at each request before your website answers it, and stops known attacks such as [NemesIIS](Security-holes). It protects NotTonight itself without any setup, see [Protection](Protection). This page is about your other websites.

## Which websites can use it

The firewall is part of a CrowdSec engine. It doesn't sit in front of your website: something has to ask it about each request. That needs no extra proxy when one of these is true.

- **The website asks by itself.** [Frames](https://github.com/trentnbauer/Frames) can: the setting is called *AppSec address*.
- **The web server that already serves the website can ask.** CrowdSec has [add-ons](https://docs.crowdsec.net/docs/appsec/intro) for Nginx, Apache, WordPress and others.

For other websites, such as an app you can't change that is connected straight to a Cloudflare tunnel, the firewall can't be used. Rules that read the website's logs still work there. They act after the first request instead of before it. See [Security holes](Security-holes).

## Switching it on

Do this on the CrowdSec engine that runs next to the website. The examples assume that its container is called `crowdsec`.

**1. Get the rules:**

```bash
docker exec crowdsec cscli collections install crowdsecurity/appsec-virtual-patching
```

**2. Let the engine answer questions.** Save this as `/etc/crowdsec/acquis.d/appsec.yaml` in the container:

```yaml
source: appsec
listen_addr: 0.0.0.0:7422
appsec_config: crowdsecurity/virtual-patching
labels:
  type: appsec
```

Don't publish port 7422 in the compose file. The website reaches it over their shared Docker network.

**3. Ban after one attack.** Without this, CrowdSec stops the request but only bans after two different attacks within a minute. NotTonight shares bans, so your other servers would not hear about the first. Save this as `/etc/crowdsec/scenarios/appsec-once.yaml`:

```yaml
type: trigger
name: nottonight/appsec-once
description: Stopped by the web firewall
filter: evt.Meta.log_type == 'appsec-block'
groupby: evt.Meta.source_ip
blackhole: 1m
labels:
  service: http
  remediation: true
```

**4. Restart the engine:** `docker restart crowdsec`

**5. Tell the website.** In Frames, fill in `http://crowdsec:7422` as the *AppSec address*, next to the bouncer key it already uses. The name in that address is the engine's service name in the compose file.

New rules arrive when the engine updates its Hub files, see [Security holes](Security-holes).

## What was tested

NotTonight's own use of the firewall is tested on every change, with the real CrowdSec and a real NemesIIS request. For Frames, its own code was run once against the real CrowdSec 1.8.3: a normal request got through and a NemesIIS request was refused. It has not been tried on a running Frames website yet.
