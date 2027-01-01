# NotToday UI conventions

Keep new screens consistent with the rest of the app. Colours, type and spacing live as CSS tokens in `web/src/styles.css`; theme switching is in `web/src/theme.ts`. Reuse shared components before writing another one. The general rules below are shared by every app built from the template (taken from Frames); add this app's own rules under *App-specific* at the end.

## Theme

- Every app has a **Light / Dark switch** (and System). It sits in Settings. (Other apps from the template have it in the header too. NotToday's top bar is kept short, and Trent chose that.) The first visit follows `prefers-color-scheme`; the choice is then saved in the browser. A small inline script applies it before first paint, so the page never flashes the wrong theme.
- Use the tokens (`--page`, `--surface`, `--raised`, `--text`, `--muted`, `--outline`, `--edge`, `--accent`, `--warn`, `--danger`, …), never colours specific to one screen. Check both themes, including hover, focus and disabled states. User content (photos, images) is never changed by the theme.

## Layout and controls

- **One primary action per screen.** Buttons and fields are 44px high with round ends. Inside rows a button is 36px (`.sm`), and can still be pressed in a 44px area.
- **One toast slot** for every short message: bottom centre.
- **Every dialog** is the shared `Modal` (or a `Sheet` on a phone), never the browser's own confirm, prompt or alert.
  - Cancel, Escape and clicking outside leave the pending action untouched.
  - Focus is trapped in the topmost modal and returned to where it was afterwards.
  - A confirmation opened on top of another modal never closes the one under it.
- **Keyboard hints:** a shortcut's key cap (`.kbd`) sits 12px after its button, never inside it.
- **Settings an environment variable sets** show as locked, with the variable's name, and say that the environment wins on restart.

## Removing data

- Anything that removes data uses red (`--danger`, with `--danger-fg` text on filled buttons) and the ⚠ warning icon, which has an aria-label of "Warning". The confirm button carries the icon before its label.
- The copy says what happens: "goes to Recently removed", or "can't be undone" when nothing is recoverable.

## AI-derived data

Put **✦** *before* data an AI produced, and only when it did. Data a person typed never gets the mark, even after it is saved. An icon-only mark needs an accessible label, such as "Suggested by AI". Accepting, rejecting and removing use their own controls, separate from the mark.

## Sign-in and account security

- Sign-in forms:
  - labelled fields and a real submit button;
  - password-manager autocomplete works;
  - the Turnstile widget sits above the button and follows the current theme.
- Authenticator QR codes are generated in the browser, with a white border in both themes.
- Recovery codes are shown once, and the page says so.

## Demo

The GitHub Pages demo runs this same UI. It shows a banner (sample data, resets on reload, built from version X). Actions that need a server stay visible, and say "not available in the demo" when used. They are never hidden.

## Checking

Check visible changes in the real app, in both themes, with long names and on a narrow (phone) screen. New controls must not overlap text or push neighbouring actions around.

## App-specific

- **Pages** are tabs in the top bar: Overview (the first), Decisions, Alerts, Servers, Vulnerabilities, Traffic, Statistics, Honeypot. Below 1,000px they are in a menu button. *Under Attack?* is beside that menu. Settings, History, *Check IP*, *Pause blocking* and *Sign out* are in the menu under the person's name. There is no logo in the bar, to save space; it is on the sign-in page.
- **Settings** has two blocks on the left: *User settings* (Account, Look and language, Notifications) and under it *Server settings* (General, People, Blocking, Data). The parts of each subject are tabs on the right. *Never block* is under Blocking.
- **Writing:** a heading says what was found, in a plain sentence (“29 addresses are blocked”, “They mostly try 123456”), with a small label above it that says what it is about. Use `part()` in `web/src/ui.ts`. Never write a finding the numbers don't show.
- **Flat:** parts of a page are divided by a thin line, not put in boxes. Only what needs attention has a colour behind it (`--warn`).
- **Worth a look:** the Overview lists what needs attention, three at first, each with one link and *Dismiss*. With nothing to show there is no box, and the map takes the full width. Dismissing hides it in that browser until it happens again. Other pages show it as notices.
- **Fonts:** Hanken Grotesk, and JetBrains Mono for addresses and commands. They are served by the app itself, so the browser asks nobody else.
- **Without signing in**, people see the pages marked `open` in `web/src/main.ts`, when that is switched on. `st.guest` says so: leave out buttons that change something, don't just disable them.
- **Keyboard:** a button or link inside `live()` keeps the focus when the page refreshes: links by themselves, buttons when they have a `data-k`. A new page starts at its heading. Buttons in a table row are read out with the first cell of their row. A dialog that only shows something closes with *Close*, not *Cancel*.
- **Decisions and Alerts** are one line per row, made by `oneLine()` in `web/src/rows.ts`. On a phone each row is a small block, and the least needed columns are left out.
- **Lists:** the search comes first above a list, then its filters. On a phone, a row with one button has it at the side, and rows with more have them underneath. Small facts on one line are separated by commas.
- **Charts** use one colour, `--accent`, and are drawn by `columns()` and `topList()` in `web/src/attacks.ts`. Every value can also be read without hovering.
- **Logo** (`web/src/logo.svg`): a sun for “today” with the bar of a no-entry sign for “not”. The same file is the favicon and sits beside the name, through `logo()`. `web/src/touch-icon.png` is the same picture without round corners, for a phone's home screen: change both together.
- The accent is green (`--accent`) and stands for what was stopped. Attackers are amber (`--dot`). The main button is the text colour turned around (`.primary`).
- Text from engines and attackers is only ever added as text (`h()` in `web/src/main.ts`), never as HTML.
- **Nobody is blocked, or everybody** (paused, `BLOCKING_DISABLE`, or attack mode): a strap under the top bar on every page, for as long as it lasts: amber when paused, red when switched off in `.env` and in attack mode.
- **World map** (`web/src/map.ts`): one amber dot per country, its area showing the number. The biggest are named when there is room, and *List of countries* under it has them all. On the Overview it runs out at the top, under the headline, and choosing a dot makes the page about that country. Lists with bars use `bars()` in `web/src/honeypot.ts`.
- **Choosing on the Overview:** a country and a scenario work together, and with the engine from the top bar. A part that can't follow the choice, such as connections stopped, is left out.
- **Syncing**, at the top of Servers: lines go left to right with an arrowhead, the picked source's lines on top in the accent. Clicking a server on the right turns on or off that it gets what the picked source finds; a ✓ shows that it does. On a phone the lines go away and the servers are under the sources.
