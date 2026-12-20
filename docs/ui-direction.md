# UI direction for the StarWalk Horizon web UI

Status: **approved.** Rohan, 18 Dec 2026: "Looks right" for the first 15 screens, and "Looks right" again the same day for the first run screens. The screens are the reference for the UI build. Sixteen more were drawn on 20 Dec 2026 and wait for his look (below). The screens are a Design canvas, https://claude.ai/artifact/8RnDx5Rf1ugpeJLKUmGAFd, and the same files are in `docs/mockup/design/` (open `Main.dc.html`). `docs/mockup/README.md` says how to rebuild them.

## Current direction

**Look.** A black ground, white actions, hairline borders, Geist and Geist Mono. Colour is for state (green, amber, red) and for data (chart lines), never for chrome. There is no accent colour, so the monochrome brand rule stands. Rohan: "white on black, like vercel does it for its UI."

**Structure.** Coolify's hierarchy: organisation, project, environment, resource, with a second menu for settings on resource and server pages. Monitoring has its own page. Each area is a few linked pages, never one long scroll. Fifteen screens in four areas:

| Area | Screens |
|---|---|
| Home and proposals | Home, Proposals |
| Projects to resource | Projects, New resource, App overview, Deployments, Environment and secrets |
| Servers and the map | Servers (a star chart of the fleet), Server detail, Add a server |
| Monitor, CA and trust | Monitor, StarWalk CA, Audit log, Keys and access, Node policy |
| People and sign in | Sign in (with the first sign in for a new person), People and access, Add person |
| First run | Install (two terminals and the tunnel), Setup 1 to 6, First run home |

One more artboard, the screen map, draws these pages, the one road every change travels and the first run. The first run screens were drawn on 18 Dec after the install proposal (`docs/design.md` section 14) and Rohan approved them as screens. That is not approval of the proposal itself.

**What is drawn only for this product**

- **Proposals.** A button that would run something on a server creates a proposal. It waits for people with hardware keys, with a ring counting down to its expiry. The page shows the exact `sw approve` command and a digest to compare with the terminal. Replacing data is drawn with hatching so it is never mistaken for a routine change.
- **A trust bar** at the foot of every page: the mTLS session, the CA snapshot age, the policy version, how many agents report, clock skew.
- **The fleet as a star chart.** Servers are stars, each line is a live session drawn from the server to the platform, and the platform is labelled as holding no authority.
- **Tick gauges** for load, white until a threshold, then amber and red.
- **Receipts** on every audit entry: touch confirmed, verified on the server, rolled back by the server.
- **The walk.** Setup has its own frame, without the sidebar. Six stars joined by a line stand for the five steps and the final test. The header says the page is reached through an SSH tunnel.
- **The access pass.** The package is drawn as a pass with a tear line: the certificate on one side, the file and its one time passphrase on the other.
- **Single machine mode, said plainly.** A note in the wizard and a banner on the first home, because the claim for that setup is narrower.

**Left out on purpose**

- A browser terminal. Bounded logs and the `sw` command line replace it.
- Any field that takes a secret value. A value typed into a page would reach Horizon in clear text, so secrets are sealed in the terminal and the page shows only ciphertext fingerprints.
- Signing in the browser. Rohan chose terminal only.

**For the build.** The design files use inline styles because the design editor edits them that way. The product UI stays script free with a strict CSP, so it will use a stylesheet and classes, not style attributes: the design files are the picture, not the code. The canvas loads Geist from Google Fonts. The product serves the font itself.

## Screens added on 20 Dec 2026, waiting for Rohan's look

Step 1.4 builds every page of the phase 1 plan, and the first design left some out. Sixteen boards fill the gaps. Each one follows a contract, and the names in them are made up, as before. Nothing in them is approved until Rohan has looked.

| Board | What it shows | Follows |
|---|---|---|
| Propose a deploy | The form: server, app, environment, image by digest, port, health check, limits, reason and expiry, and four values the server refuses | C2 3, C8 5 |
| Propose a removal | What a removal does, the app name to type, reason and expiry | C2 3.1 |
| Remove a server | What revoking a node does and does not do, the server name to type, and the same command for root | C8 5, C7 10 |
| Renew your certificate | The new package, offered when 60 days are left | C7 9 |
| Sign in, when it goes wrong | A wrong password, a locked sign in, too many attempts, a session that ended, a certificate that ends soon | C7 7.2 |
| Activation, when it goes wrong | A wrong code, a code that is void, a password that is refused | C7 6 |
| Setup, when it stops | A wrong setup code, a refused password, a port in use, a failed check, a software key, a machine that cannot run apps yet | C9 8 and 5.2 |
| Setup, going live and finishing | Going live, a unit that did not start, a package offered once, going back, the first sign in, finished | C9 8 |
| Errors | A page not found, and the other codes of C8 section 7 in the same layout | C8 7 |
| Empty pages | Proposals with nothing waiting, and six other lists with nothing in them | |
| Phone and tablet | Sign in, home, the menu, a proposal and the servers at 390 wide, and the proposals at 820 wide | |

**Narrow widths.** From 1200 up the pages are as drawn. From 700 to 1199 the menu shrinks to a rail of icons, and a second column goes under the first when it does not fit. Under 700 there is a top bar with a menu button and one column, tables become lists of cards, every control is at least 44 px high, and the trust bar takes two lines. The menu is a drawer made with a details element, so it needs no script.

## Earlier notes, before Rohan's answers

What follows was written for the first mockup. The effects it lists (CSS and server drawn SVG, no script) still apply to the build.

## The short version

Rohan wants the UI to feel alive and well made, not like a bare admin table. I agree, and it is possible without giving up the rule that the web UI runs no JavaScript. Modern CSS and SVG drawn on the server now do most of what the animation libraries do: entry animations, smooth changes between pages, numbers that roll, lines that draw themselves, hover cards, motion that switches off for people who ask for less. So the plan is: a rich UI with zero script, and a narrow, reviewed path for one script later if something truly needs it.

## Why script in the web UI is the thing to avoid

- The platform's power rests on people approving the right intent. Approvals happen in the CLI, not the browser, precisely because a page Horizon serves could show one thing and get another signed. A script free page also keeps proposals honest: what the form shows is what is sent.
- The data on the page comes from nodes, through the CA. Our defence is that it is only ever text. A page with no script has nothing for an injection to run in.
- Every npm package brings its own dependency tree and build chain. That is the supply chain the plan keeps out.

## What we can do with no script at all

| Effect | How | Idea taken from |
|---|---|---|
| Smooth morph from page to page (overview to a certificate and back) | Cross document view transitions in CSS (`@view-transition`). The browser animates between two server rendered pages | motion (layout transitions) |
| Live feel | The page reloads itself every 30 seconds with a meta refresh, and the view transition makes the reload a smooth update, not a flash. Unverified: browsers may skip view transitions on a reload, so the refresh may need to point at the page's own address with the snapshot sequence in it. To be tested in the mockup | motion, ola |
| Cards and rows arriving in a stagger | `@starting-style` plus `transition-delay` set by row position | anime.js (`stagger`), affectUI Text Reveal |
| Counts that roll to their value | A typed CSS custom property (`@property`, integer) animated and shown with a CSS counter | affectUI Number Ticker |
| Ticks and progress rings that draw themselves | SVG drawn by the server, `stroke-dashoffset` animated in CSS | affectUI Progress Tracker |
| Expiry timeline: every certificate as a bar from now to its expiry, a "today" line, the 30 day zone shaded | SVG drawn by the server from the view model. No chart library | affectUI Trace Waterfall |
| Certificates by node as a treemap, sized by count, shaded by worst status | SVG laid out by the server | affectUI Context Map |
| Topology: CA to intermediate to nodes, and routes from outreach to app | SVG tree laid out by the server | affectUI Agent Tree, Tree View |
| "What changed since the last snapshot": renewed, newly expiring, node went unreachable, doctor check failed | We keep the last 20 snapshots, so the parser can diff them. Plain markup | affectUI Change Summary |
| Hover and focus cards with detail | The HTML `popover` attribute with `popovertarget`. Works without script, and with a keyboard | affectUI Hover Card |
| Expand a row for detail | `<details>` and `<summary>` | affectUI Tree View |
| A slow drifting grid behind the header | A CSS background animation | affectUI Grid Background |
| Snapshot age that pulses when stale | CSS animation on a class the server sets | affectUI Thinking Loader |
| Empty state before the first snapshot | Plain markup and one SVG | affectUI Empty State |
| Layout that adapts to the space it gets | Container queries | affectUI |
| Less motion for those who ask | Every animation inside `@media (prefers-reduced-motion: no-preference)` | affectUI, motion |
| Dark and light | `prefers-color-scheme`, monochrome both ways | affectUI |

All of this fits the CSP in the plan (`style-src 'self'`, no script). Sizes and positions go in SVG attributes or in classes from the one stylesheet, never in inline `style`, so the CSP stays strict. Fonts (Geist Mono and the wordmark) are served from Horizon itself, never from a font service.

The static report gets the same look and the same SVG charts, with the animations, in one file.

## The 14 projects, one by one

| Project | What it is | Use here |
|---|---|---|
| affectUI | React components for agent apps, MIT | **Ideas only.** The best source of patterns: change summary, waterfall, treemap, tree, empty state, number ticker, proposals waiting for approval. It is React, so no code is used. Its README invites adding its MCP server to the coding tool. I did not, and would not without your say |
| Motion | Animation library for React, Vue and JS | Ideas only: layout transitions, springs. View transitions give us the layout part without it |
| anime.js | Light animation engine, MIT, actively kept | Ideas only: staggers and easing curves, which CSS can copy. **The one candidate** if we ever allow a script (see below) |
| shifty, TweenJS, ola | Tweening and value interpolation | Not needed. CSS transitions and `@property` cover tweening. TweenJS has had no change since 2023 |
| Konva, two.js | 2D canvas and drawing frameworks | No. Canvas content is pixels, not text: no screen reader, no copy, no find in page. Our charts are SVG drawn by the server |
| LUME | 3D HTML elements over WebGL | No. WebGL adds a large GPU surface to a security tool for little gain |
| Lottie | Plays After Effects animations from JSON | No in the web UI. It runs a JSON animation format in the page, and its expression support needs `eval`, which the CSP forbids. Fine for marketing media |
| Manim, Motion Canvas, Remotion skills | Tools that render explainer videos | **Not for the web UI, but good for StarWalk.** For example, a short video of the push only model: the CA reaching out, never listening. The master plan says media is made only by the brand studio agent, so this is yours to route there |
| gifenc | GIF encoder in JS | Same as above: for making demo GIFs of the UI for the README, on a laptop, never in the product |

## If a script is ever truly needed

Only if CSS cannot do something you want, and only with your yes:

- One file, vendored into this repo, read in full, no dependencies, no npm install, no build step. anime.js is the likely candidate.
- Served from Horizon with a CSP hash, never from a CDN.
- Only on read only pages. Never on any page that shows or creates a proposal.
- The page must still work fully with the script blocked.

## Questions that are still open

1. **Zero script in the product UI.** Script free by default, with CSS and server drawn SVG for the effects. Not yet confirmed by Rohan.
2. **Explainer videos.** Do you want me to note Manim, Motion Canvas and Remotion for the brand studio agent, or leave that to you?

Answered 18 Dec: colour (white on black, state and data only), the mockup (built, now a Design canvas), approvals (terminal only).
