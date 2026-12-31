# Email

With a mail server under *Settings → Email*, NotTonight sends:

- **sign-in links**, when you add someone or give them a new link. The link is also shown to you, so a lost email doesn't matter;
- **warnings**, to the addresses in *Who gets an email when something is wrong*: an engine or server that stopped answering, a list that can't be read, a failed backup, an attack starting, or a [security hole](Security-holes) in software you run. That last one doesn't name the software. Each one is sent once, when it starts.

Most mail providers use port `587`. NotTonight switches to encryption there by itself. For port `465`, tick *Encrypted from the start*. A password is never sent without encryption, and the server's certificate has to be valid.

Save, then press *Send a test*. The error it shows is what the mail server answered.

Tested against a stand-in mail server only, not against a particular provider.
