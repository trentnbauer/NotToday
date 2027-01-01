# Demo pages

[trentnbauer.github.io/NotToday](https://trentnbauer.github.io/NotToday/) shows NotToday with a made-up homelab. There is no server behind it: everything runs in your browser, and what you change is gone after a reload.

You can block and unblock, choose who shares with whom on the Servers page, start a server and edit the never-block list. The rest can be looked at, not used.

## How it is made

`npm run demo` builds it into `dist-demo/`:

1. It starts the real server with an empty database in memory and fills it with a made-up homelab, `sample()` in `scripts/demo.ts`. Every address in it is one of those reserved for examples.
2. It asks that server everything the pages ask for, and saves the answers in `demo.json`. So a new page is in the demo as soon as it is in the app. A page that sends something with its question needs more: list the questions at the end of `demoData()`, as for the period on *Overview*, or make the answer in `web/demo/demo.ts`, as for *Alerts*.
3. It copies the real pages. `web/demo/demo.ts` answers their calls from those saved answers, and moves the times along so they stay recent.

When you add a page, add something for it to show to `sample()`. If visitors should be able to change something there, add it to `edits` in `web/demo/demo.ts`.

Try it on your own machine:

```bash
npm run demo
npx serve dist-demo
```

The *Publish demo* workflow puts it online after each merge to `main`. It needs *Settings → Pages → Source: GitHub Actions* once.
