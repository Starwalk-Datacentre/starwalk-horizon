# Documentation plan: one guide, from install to everything else

Status: **approved.** Rohan, 23 Dec 2026, asked "Approve the documentation plan as recommended?": "yes, for the subdomains and record or any domain work i have already connected cloudflare for you to use. plan is approved, get to work". That accepts the six recommendations of section 13.  Written by the platform agent from the source of the installer, the setup pages, the panel, `sw`, `swh`, the contracts, the README, the guide and the website. Where it says how something behaves, I read that in the code or in an earlier test report. I ran nothing new on a server for it. Order, not dates.

## 1. What it delivers

Someone who has never seen Horizon gets from an empty Linux machine to their own running app by reading one page at a time. Nobody has to help. After that, every question about using Horizon has one page that answers it.

**Done when:**

1. A person who is new to Horizon follows the quick start on a clean machine and ends with a running app, without help. Every place where they stopped is written down and fixed.
2. Every command, panel page, setting, server rule and reason for a refusal has an entry in the guide. CI fails when one is missing.
3. The README, the website and the guide agree, because they are one text. Nothing in them is untrue of the newest release.
4. The quick start is run word for word on a clean machine for each release.

## 2. What is wrong today

| What | Detail |
|---|---|
| **The install line on GitHub fails** | The README and the guide name `0.1.0-rc.2`. It is not released yet, so the download answers 404 (checked 23 Dec). It works once the tag is pushed and the release run is done |
| **The website is out of date** | Its Horizon page says "No release yet" and "There is nothing to install yet". `0.1.0-rc.1` is published |
| **The website has no Horizon docs** | Its Docs menu always opens StarWalk CA's |
| **One long page does every job** | Install, keys, first app, second server, trial keys, faults, upgrades and attackers share `docs/getting-started.md` |
| **Most tasks have no page** | Adding a colleague, running your own image, allowing another registry, updating and going back, a domain in front of an app, changing a server's rules, two approvals, a lost key or laptop |
| **A limit is missing from the README** | An app cannot have environment variables, its own start command or a private image yet. That stops many real apps, and the "Not yet" list does not say it |
| **On a Mac, the way without a security key stops** | The guide skips the step that has `brew install openssh`, and `sw login` refuses without it, whatever the key. The error says what to run. The guide does not |
| **The product never points to its docs** | Not in the installer, the setup pages, the panel, `sw` or `swh` |
| **Two words for one thing** | The panel says server. The commands and one menu item say node |

## 3. One text, shown where people are

**The guide is written once, as Markdown, in this repository under `docs/guide/`.** GitHub shows the files as they are. The website shows the same files under `starwalk.tech/horizon/docs`.

| Place | Its one job | It holds | It never holds |
|---|---|---|---|
| README on GitHub | Decide, and start | What Horizon is, why, the install line, what happens next, what works and what does not | The steps after the install, lists of commands |
| `starwalk.tech/horizon` | The same, for people who do not start on GitHub | The short story, the same list of what works, one button to the quick start | Facts typed in by hand |
| `starwalk.tech/horizon/docs` | Everything about using it | The guide, with a menu and copy buttons | A second version of any page |
| Installer, setup, panel, `sw`, `swh` | The next step, at the moment it is needed | One command or one link | Long explanations |
| `docs/contracts/`, `docs/design.md` | Proof, for people who check | Formats, protocols, attacker tables | Steps that a user needs |

**How the website gets the text.** A script in the website's repository copies `docs/guide/` from a release tag of this one. The change is read as a diff and pushed like any other. The site builds its pages from that copy, and each page says which version it describes.

**Why the text lives here.** A change to a command and to its page land in the same commit. CI can compare the two. The guide works on GitHub even when the website is down.

**What I would not do:**

- Write Horizon's pages by hand in the website. That is how its Horizon page became wrong within a day.
- Load the text from GitHub when a visitor opens a page. The site would change with nobody reading the change.
- Use a hosted docs service. It is one more account that could change an install line.

## 4. The pages

One job each. "Today" says where the content is now.

| Page | The question it answers | Today |
|---|---|---|
| **Start here** | | |
| Horizon in five minutes | What is it, which five words do I need, and can it run my app? | Parts of the README |
| Quick start | How do I get from an empty machine to a running app? | Guide, steps 1 to 5 |
| Run your own app | What must my app be like? How do I find its digest, update it and go back? | New |
| Give an app a domain | How do I put my own reverse proxy and HTTPS in front of it? | One sentence |
| Add a server | How do I add the next one? | Guide, step 6 |
| Give Horizon its own machine | How do I set it up for servers I rely on? | New |
| **People** | | |
| You were invited | I got a file, a passphrase and a code. What now? | New |
| Add and remove people | How do I let a colleague in, and out again? Which role? | New |
| Signing keys | Which key, a spare one, a Mac, trying it without one, adding a key to a server | Parts of the guide |
| **Every day** | | |
| Propose and approve | What do the fields mean, what does `sw` show me, what happens after? | Parts of the guide |
| Logs, receipts and the audit log | What happened, and how do I check it? | Two lines |
| **Servers** | | |
| Server rules | What does a server allow, and how do I change it? Ready recipes: another registry, more memory, two approvals, more time to approve | A contract |
| Rules for many servers | How do I change rules with my owner key, without logging in to each server? | A contract |
| **Keep it running** | | |
| Back up and restore | How do I get everything back after a bad day? | Guide, last part |
| Upgrade, go back, uninstall | How do I move to a new version, or leave? | Guide, last part |
| Lost something? | Password, package, passphrase, signing key, laptop, server, Horizon's machine | One line |
| **When it does not work** | | |
| Troubleshooting | I see this. What do I do? | Six lines |
| Why was my change refused? | Every reason, in plain words, with the fix | In the panel only |
| **Look it up** | | |
| `sw` commands | What does each one do? | Usage text |
| `swh` commands | What does each one do? | Usage text |
| Files, ports and settings | What is where, and what can I change? | Contracts |
| How safe is it? | What it protects, what it does not, one machine or two, what an attacker gets | README, design |
| Questions | The short answers | README |
| Verify a release | Is this download really yours? | `docs/verifying-releases.md` |
| What changed | What is new in each release? | New |

**The five words** are proposal, approve, server rules, access package and signing key. Everything else in Horizon follows from them.

**About signing up.** There is no sign up page, on purpose. Setup makes the first person, and an Admin invites everyone else. "You were invited" is written so that an Admin can send its link to a colleague who has never heard of Horizon.

**One path needs a test before its page.** I found no command that turns a one machine install into one where Horizon has its own machine. The page would have to say: start again there. I try that on clean machines first.

## 5. The quick start, line by line

This page decides whether people stay. These are the lines a person types today for a first app on one machine, with a security key:

| Step | Today | After this plan |
|---|---|---|
| Install Podman | 2 | 2 |
| Install Horizon | 1 | 1, and shorter |
| Open setup | 1 | 1 |
| Make a signing key | 1 | 1 |
| Install `sw` | 10 | 1 |
| Sign in with `sw` | 1 | 1 |
| Approve the app | 1 | 1 |
| Open the app | 1 | 1, copied from the app's page |
| Pin the server's key | 2 | 0. It moves to the page on logs and receipts, which is the first to need it |
| **Total** | **20** | **9** |

Without a security key it is 29 today and 10 after. A Mac needs one line more in every case, for Homebrew's OpenSSH. Section 9 has the product changes behind these numbers.

## 6. The README

**The goal** (Rohan, 23 Dec 2026, after the approval): "make the readme so engaging that the user would love to ry this at least once ... not to voerfill but to impress and actually talk what people would actually and brutally honestly find nice about it and just feature it out htere. put media nicely to showcase because visual contact is the best when it comes to readme."

So it shows before it tells. From 294 lines to about 130.

1. Banner, one sentence, and a short moving picture of the real thing: propose in the browser, approve in the terminal, the app is running.
2. Install: one line, and right under it how to read the script first.
3. Three or four things people would honestly like, each with a real picture and two lines of text. No adjectives that a reader cannot check.
4. How a deploy works: the diagram.
5. What it cannot do yet, said as plainly as what it can, with the missing limits added.
6. One machine is a smaller promise: one paragraph and a link.
7. Doors into the guide: I want to try it, I was invited, I run it, I want to check its security.
8. Contributing, security, licence.

Every picture comes from the real pages and the real terminal, with made up names, and says in words what it shows. Someone whose system asks for less motion gets a still one.

The FAQ, "If something goes wrong" and "Is it for you?" move into the guide. "Working on the code" becomes `CONTRIBUTING.md`, which GitHub shows to people who open an issue.

## 7. How a page is written

- One page, one job. The title is the job, in the reader's words.
- First what you will have at the end, then what you need, then numbered steps.
- Every command says where to run it: **On your computer**, **On the server** or **In your browser**. On the website this becomes the label beside the copy button.
- After a step comes what you should see, and a link for when you see something else.
- One way per page. Other systems and special cases come last or have their own page.
- One word for one thing. The guide says server. It explains node once, where a command uses it.
- Plain Markdown, no HTML, so that GitHub and the website show the same.
- A picture only where the reader has to compare it with their screen, made from the real pages with made up names.

This is how the start of a page would read:

```markdown
# You were invited

At the end you are signed in to your team's Horizon. You do this once.

There is no sign up page. People get in only when an Admin invites them.
You need three things from yours:

| What | How it should reach you |
|---|---|
| A file, `starwalk-access-NAME.p12` | By email or chat |
| A passphrase of five words | By a call or another app, never with the file |
| An activation code | With the passphrase. It works once, within 24 hours |

All three came in one message? Ask for new ones. Someone else may have read it.

## 1. Import the file

**On your computer**, a Mac. Here are [Windows](#windows) and [Linux](#linux).

1. Open Keychain Access and choose **login**. iCloud refuses the file.
2. Choose **File**, then **Import Items**. Pick the file and type the five words.
3. Open the access CA root that came with it and set it to **Always Trust**.
4. Restart your browser.

**You should see** your new certificate in the list.
Something else? [The file does not import](troubleshooting.md#the-file-does-not-import)
```

## 8. Easy, and still secure

1. The way shown first is the safe one. A weaker way has its own page and says what you give up.
2. No page tells anyone to skip a check: not a server's SSH host key, not a certificate warning, not a checksum, not a server's report key.
3. Right under every `curl … | sudo bash` is how to read the script first.
4. `sw` comes from the release, never from a Horizon. The tool you approve with must not come from the machine that may have been taken over.
5. An access package and its passphrase reach a new person by two different ways.
6. Trying Horizon without a security key is called a trial wherever it appears.
7. The README, the quick start and the security page all say that one machine is a smaller promise.
8. No page claims more than `docs/design.md` does.
9. Every name, address, key and code in an example is made up.

## 9. Small product changes that make pages shorter

The best page is one that nobody needs. In order of what they save:

| | Change | What it saves | What it touches |
|---|---|---|---|
| 1 | **`sw` in one line.** `get.sh` can also install `sw`, with the checks it already has | 9 typed lines | `get.sh`, contract C9 and the first exception in design 15.1. No third script |
| 2 | **Trial keys in one command.** One `swh` command, run by root, switches software keys on in Horizon and on that machine's server, and adds your key | 8 lines in a root shell become 1. Still off by default, root only and labelled | `swh`, contract C9 |
| 3 | **A short address and no version.** `gethorizon.starwalk.tech`, as StarWalk CA has `getca.starwalk.tech`. The `get.sh` of a release installs that release | The version, typed twice, and an edit to several pages at each release | Rohan's DNS, `get.sh`, the release workflow |
| 4 | **`reload` says whether the new rules were taken.** Today it answers "changed" even when the file has a mistake and the old rules stay | The worst trap for anyone who edits a server's rules | The node helper |
| 5 | **The app's page shows the command that opens the app.** Contract C2 3.1 says it does. The page shows only the port | One thing to work out | The panel |
| 6 | **The deploy form offers only the times the server accepts.** Today it also offers 4, 12 and 24 hours, which a new server refuses. Only small text says so | A refused change | The panel |
| 7 | **Links to the right page** at the end of the installer, in setup, on empty panel pages and in `sw`. Horizon's pages send no referrer, so a link does not tell the website where your Horizon is | Searching | Texts |
| 8 | **The stuck answer.** A server's answer can wait until its node service is restarted. This is a known fault | A line in troubleshooting | The node agent |
| 9 | **"Node policy" in the menu becomes "Server rules"** | One word to explain | A label |

A change that touches a contract comes to Rohan as a revision first.

**What no page can fix.** Many real apps need settings and a place for their data. Horizon has neither yet. The roadmap has secrets in phase 4 and does not name plain settings or volumes. I suggest we talk about that order after this plan. For a user it would simplify more than any page.

## 10. Keeping it true

- **In CI, in Rust, in `cargo xtask`:** every command, setting, server rule and refusal reason in the code has its entry in the guide, and the other way round. Every link works. Every command says where to run it. The version stands in one place.
- **In the same commit:** a change to a command, a setting or a screen changes its page.
- **At each release:** the quick start is run word for word on a clean machine, the website takes the new text, and the live pages are opened once.

## 11. The website

- `/horizon` takes its status, its install line and its list of what works from the copied files.
- `/horizon/docs` has the index and one address per page. The menu is made from the guide's own index.
- **Docs** in the top menu follows the product you are reading. On the company pages it opens a page with two doors, StarWalk CA and Horizon.
- The pages work without JavaScript, load nothing from other sites and refuse raw HTML in the text. The site's strict content policy stays as it is.
- Each page says which version it is for and links to its file on GitHub.
- There is no search box at first. The index has one line for every page.

## 12. Order of work

| Step | What | What you can look at |
|---|---|---|
| 0 | Rohan pushes the tag `v0.1.0-rc.2` | The install line on GitHub works |
| 1 | The website stops saying that there is nothing to install | A correct Horizon page, with a link to the guide on GitHub |
| 2 | The first hour: the README, "Horizon in five minutes", the quick start, "Run your own app" | The path from nothing to your own app, run word for word on a clean machine |
| 3 | Product changes 1 to 3 | The quick start gets shorter, to 9 lines |
| 4 | The docs section of the website, with the pages that exist by then | `starwalk.tech/horizon/docs`, live with the next release |
| 5 | The other pages in groups: people, every day, servers, keep it running, trouble, look it up. The CI checks come with them | Each group, as it is done |
| 6 | Product changes 4 to 8, each with its page | Fewer steps, fewer faults |
| 7 | Someone who is new to it follows the guide while Rohan watches | The list of where they stopped, and the fixes |

Step 2 describes the release as it is today, so its users have correct pages at once. Each product change then takes lines out of them in the same commit.

## 13. Decisions for Rohan

| | Question | What I recommend |
|---|---|---|
| 1 | One guide in this repository, shown by GitHub and by the website? | Yes |
| 2 | Who works in the website's folder? My rules keep me in this one | A session of its own there, with a brief from me. It builds the docs section and corrects the old lines. It writes no facts about Horizon itself |
| 3 | Which product changes of section 9? | 1 to 8. Number 9 is a matter of taste |
| 4 | The short address? | Yes. Rohan adds `gethorizon.starwalk.tech` where `getca` is set up. I give the exact target |
| 5 | The shorter README, with its FAQ and two tables moved into the guide? | Yes |
| 6 | The rule that every document ends with a table of what an attacker gets, for 25 short pages? | One full table on "How safe is it?", and one line of care on each page with a risk. Contracts, design and plans keep the rule. This changes a line in `CLAUDE.md`, so it needs his words |

## 14. What it leaves out

StarWalk CA's docs, translations, videos, and pages about things that do not exist yet. The guide says "not yet" and stops there.

## 15. What an attacker gets

| If this happens | They get |
|---|---|
| Someone takes over the website, its DNS or the short address | Everyone who pastes an install line from there runs the attacker's script as root, until it is noticed. The same lines are on GitHub, the release files are signed, and every install line has the way to read the script first beside it. This does not stop someone who checks nothing |
| Someone gets a false change into the guide | The same, on GitHub at once and on the website after a release. Commits are signed, and the website takes the text only as a diff that a person reads |
| Someone sends a colleague a false invitation | A person who may import a stranger's certificate and type a password into a false page. "You were invited" tells them to check the address with their Admin by a call |
| Someone watches who opens the docs from a Horizon | That a person read a page, and from which network address. Not where their Horizon is |
| Someone reads every page | How Horizon works, which is public anyway. No page holds a real name, address or key |
