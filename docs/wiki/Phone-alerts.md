# Phone alerts

NotTonight can send its warnings to your phone: an attack starting, an engine or server that has gone quiet, a list that can't be read or a failed backup. Set it up under *Settings → Phone alerts*. Use ntfy, Discord or Telegram, or more than one: each gets every warning.

Save first, then press *Send a test*. If it fails, the message says what the service answered.

## ntfy

The simplest: a free app, without an account.

1. Install the [ntfy app](https://ntfy.sh/) and subscribe to a topic. Anyone who knows the topic can read it, so give it a long name nobody can guess.
2. Enter its address, such as `https://ntfy.sh/your-topic`.

Your own ntfy server works too. If its topic is protected, add an access token.

## Discord

1. In your Discord server, open the settings of a channel, then *Integrations → Webhooks*.
2. Make a webhook, copy its address and enter it. Anyone with that address can post in the channel.

## Telegram

1. Write to `@BotFather` in Telegram, send `/newbot` and follow the steps. It gives you a bot token.
2. Send your new bot any message. A bot can't write to you first.
3. Open `https://api.telegram.org/bot<token>/getUpdates` in your browser, with your token in place of `<token>`. The number after `"chat":{"id":` is the chat ID.
4. Enter both. For a group, add the bot to it and use the group's ID, which starts with a `-`.

## Good to know

- Each warning is sent once, when it starts. Nothing is sent when it is over.
- When a service can't be reached, NotTonight tries again every minute for as long as the warning lasts. It also shows a warning of its own on the pages, and sends that by email and the other services you set up.
- The messages contain the names of your engines, servers and lists, and pass through the service you choose.
- If NotTonight itself or its internet connection is down, nothing can be sent.
- The addresses and tokens are encrypted, and never shown again after saving.

ntfy is tested against a real ntfy server. Discord and Telegram are tested against a stand-in only.
