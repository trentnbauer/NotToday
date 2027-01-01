# Email

With a mail server under *Settings → General → Mail server*, NotToday sends:

- **sign-in links**, when you add someone or give them a new link. The link is also shown to you, so a lost email doesn't matter;
- **warnings**, to the addresses in *Who gets an email when something is wrong*: an engine or server that stopped answering, a list that can't be read, a failed backup, an attack starting, or a [security hole](Security-holes) in software you run, without naming the software. Each one is sent once, when it starts. For the same warnings on your phone, see [Phone alerts](Phone-alerts);
- **a weekly summary**, to the same addresses.

## The weekly summary

Every Monday at 8:00 (the time zone in `TZ`), it covers the 7 days before:

- how many attackers were caught, compared with the week before, where they came from and what they tried;
- how many addresses are blocked, and how many connections each server stopped;
- anything unusual: twice as many attackers, a known security hole being tried, a kind of attack not seen before, and the week's warnings.

NotToday counts stopped connections per week from this version on, so the first summary can show fewer than there were. The comparison and *Not seen before* start when there are two weeks to compare.

*Send a summary now*, under *Settings → Notifications → Email*, sends one straight away. To stop them, untick *Also send them a summary every Monday*. If the mail server can't be reached on Monday, NotToday tries again every hour for two days.

## Setting it up

Most mail providers use port `587`. NotToday switches to encryption there by itself. For port `465`, tick *Encrypted from the start*. A password is never sent without encryption, and the server's certificate has to be valid.

Save, then press *Send a test*. The error it shows is what the mail server answered.

Tested against a stand-in mail server only, not against a particular provider.
