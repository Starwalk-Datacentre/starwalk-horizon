# The interface of Horizon

Status: **approved by Rohan on 25 Dec 2026, fourth version,** without the parts marked "Proposal" (section 12). Written by the platform agent. It belongs to a drawing of the whole dashboard that can be pressed. He tried that drawing and corrected it three times before anything was built.

He tried the first version on 25 Dec 2026. The look and the layout stay. Four things were wrong, on every page: an icon did not say which app it stands for, every button looked the same, titles and buttons were sentences where a term is enough, and the mark was not StarWalk's. Sections 3 to 6 are the rules that came from it. He tried the second version on the same day. **Add app** looked like any other button, and he asked for a map of the network on the overview. Both are in sections 3 and 7.

He tried the third version, again on the same day. He asked for six things and left the rest as it was: a compose file that one pastes, with the secrets set before anything is deployed. Movement at the sign in and in the logo. Logos in their colors. Green, yellow, red and grey for the states. A shorter map on the overview. And a page of its own for the whole network. He settled that one on the same day: it stays, and it comes together with domains. They are in sections 5, 6, 7 and 9. The drawing has the rules on a page of its own, **Design rules**.

With his yes this replaces section 3 of `docs/plan-0.2.0.md` and "Current direction" in `docs/ui-direction.md`, and the drawing moves into `docs/mockup/`, with made up names and without the logos of others. Sections 1 to 8 are what the decision is about. From section 9 on it is for whoever builds it.

## 1. The idea

People who look after servers know how such a tool is laid out: a menu on the left, search at the top, lists, and a page with tabs for each thing. We keep that. It is quick, and nobody has to learn it. What is ours is what the pages say, and how they answer.

| What people are used to | Here |
|---|---|
| A first page with counts and gauges | **Needs attention,** the most urgent first: what is wrong, since when, and the button for it. When nothing is wrong, one line says so |
| Rows of green labels | Quiet rows with one small sign each. What has a problem stands at the top, in yellow or red |
| A version number, and nobody knows whether it is old | The available version beside it, and **Update** in the row |
| A press, and then a log to read | **Each step while the server does it:** pull image, backup, start, health check |
| An update that fails, and an evening of repair | An automatic rollback with the data, and the reason on the page. Any update can be rolled back for 7 days |
| What an app may do is hidden in a file | **Permissions** on the app's page. Everything not listed there is blocked |
| A compose file to rewrite until the tool takes it | **Paste it as it is.** StarWalk asks for the secrets that are missing, and says what it does not import and why |
| A drawing of the network that somebody made once | **One that Horizon draws,** and that answers: who can reach this, and what goes offline with it |
| A long menu | Six entries. Network joins them with domains, and StarWalk CA when one is connected |
| A search that finds | A search that also acts: "restart photos", Enter, Enter |

Security is not a page of its own. It is the sign of a key on each button that needs your security key, and a window on your own computer that says what you approve.

## 2. Rules for every page

1. **The title is a noun, and one line of facts stands below it.** "Apps", then "24 apps on 4 servers. 6 updates available."
2. **At most one filled button.** It belongs to the most urgent thing on the page (section 3).
3. **The sign of a key on a button** means that it needs your security key. It opens StarWalk on your computer. Every other button acts at once.
4. **What takes something away asks first** and names what will be missing: "photos.example.com goes offline until photos is started again. Its data is kept." The other daily actions do not ask, because they lose nothing.
5. **The result stands in the page.** One line at the top after a press. An error stands at the field it is about, and what was typed is still there.
6. **Color never stands alone.** A word and a shape say the same.
7. **A number has its limit or its meaning beside it.** "3.3 GB, limit 6.0 GB." "93 GB free. At 9 GB a day it is full in about 10 days."
8. **What your role cannot do is not there.** What does not work right now is grey, and the page says why.
9. **No page asks for the password of an app, a passphrase or a key.** None has a terminal.

## 3. Buttons

**The surface says how strongly an action is recommended. The color says what it does to a running system.** Both are the same on every page.

| | Filled: the next thing to do | Outlined: every other action | Text only |
|---|---|---|---|
| **Adds something,** or only shows something: a version, a backup, a log | White | Grey | Cancel, Clear, Dismiss, links |
| **Creates something new:** an app, a server, a domain, a user | White, with a plus on a black tile | Grey, with a plus on a white tile | |
| **Interrupts, or goes a step back.** Nothing is lost | Amber, only where it is the recommended fix | Amber | |
| **Removes:** offline, access ended, data gone | Red, only as the last confirmation | Red | |

| Action | Color | Before it acts |
|---|---|---|
| Add an app, a server, a security key | None, with the plus | Security key |
| Add a domain, invite a user | None, with the plus | |
| Open, Logs, Start | None | |
| Update | None. It makes a backup first, and is rolled back if it fails | |
| Back up now | None. The page says that the app pauses for it | |
| Unlock a server | None | Security key |
| Restart, Roll back | Amber | |
| Lock a server | Amber | A question |
| Restore a backup | Amber | Security key |
| Stop | Red | A question |
| Remove a domain, revoke access | Red | A question |
| Remove an app, a security key | Red | Security key |
| Disconnect a server | Red | Its name has to be typed |

- **The most urgent matter gets the filled button.** On the overview that is **Restart** while an app is unhealthy, and **Update all** only when nothing is critical.
- **What creates something stands in the header of the page where the new thing will appear:** Add app on Overview and Apps, Add server on Servers, Invite user on Users. On the page of a server, Add app has chosen that server already. The plus tile is the only one of its kind, so such a button is found without reading.
- **The last question names what goes offline.** Stopping the proxy says "23 domains go offline", not "the app goes offline". Its button repeats the action.
- **Hatching means one thing: this cannot be undone.** It appears in one place, at the edge of the red strip in StarWalk's window, once **Delete data and backups** is chosen. Beside the key it then says how much: "Touch your security key to delete 7.0 GB of data and 3 backups".
- **Disconnect server** stays dim until the name is right.
- **The main action stands at the edge of its group:** last in headers, rows and windows, first in forms. The red one stands farthest away from it.
- **Amber is only for buttons.** A state is never amber (section 9), so a warning and a button that interrupts are not confused.
- **One action has one name, one icon and one color,** on every page, in every menu and on the phone.
- A large button has an icon and a word. A small one has the word only. In a list with many rows the icons stay grey, and take their color when one points at the row or reaches it with the keyboard. Otherwise a list of 24 apps would be a wall of red.

## 4. Words

A page title is a noun. A button is a verb, or the name of what it opens. An explanation stands only where the consequence is not obvious. Whoever runs servers knows the usual terms, so we use them, and each thing has one name.

| Not | But |
|---|---|
| What you will allow, what it may do | Permissions |
| Where should it run? | Server |
| See the log | Logs |
| Settings of an app | Environment variables |
| Kept safe | Secrets |
| Programs | Containers |
| Folders | Volumes for its own, host folders for those of the server |
| Copies, go back | Backups, roll back |
| By itself | Automatic |
| Ready, a new line | Available, major version |
| Address, who gets in | Domain, access |
| Not answering, silent | Unhealthy, offline |
| Exited, crash loop | Error |
| The way in | Route |
| Can be reached, cannot be reached | Reachable, internal |
| People, lock out | Users, revoke access |
| Rules of a server | Policy |
| A touch | Security key |
| This Horizon | Instance |
| Notices, a second place | Notifications, off-site backups |
| Move from Docker | Import from Docker |

What a person approves is said in full sentences as before, in StarWalk's own window. That text belongs to the contracts (C2, C8), and these rules do not shorten it.

## 5. Icons of apps and servers

**Nobody has to choose one.** Horizon takes the first of these that fits:

1. The logo of the product, matched from the image name of the app's first container. A server has the logo of its system.
2. A StarWalk icon that fits the name of the app: a cart for `shop`, a calendar for `calendar`.
3. The first two letters.

**Everybody who may press the daily buttons can change it,** so an Admin and an Operator. The icon at the top of an app's page opens the choice, and so do its settings and its menu. It is one page: a search over everything, a few suggestions for this app first, then the libraries. A press sets the icon at once. **Reset to automatic** goes back.

| Library | Number | Licence |
|---|---|---|
| Logos, from Simple Icons 16.41.0 | 3,360 of 3,478 | CC0 1.0 for the collection. 226 logos name a licence of their own: those under Apache 2.0 and CC BY are in, with credits. 43 under share alike terms are in too, in a folder of their own, where they keep their licence. 96 with other terms are out, and 22 that are too long. The marks belong to their owners |
| Symbols, from Lucide 1.96.0 | 2,212 | ISC, and MIT for those from Feather. The licence text ships with Horizon |
| StarWalk icons, drawn for this | 60 | Ours |
| Letters | Any two | |

- **They ship with Horizon.** No page and no server asks an outside service for a picture. Such a service would learn which apps somebody runs.
- **An icon is a help for the eye and never a proof.** It is kept in Horizon, needs no approval, and is not in what one signs. StarWalk's window names the app and its image in words and shows no icon.

**Logos have their own colors** (his decision, 25 Dec 2026), because one finds an app faster by them. Many logos are red or green, and here red means an error and green means running. Three rules keep the two apart:

- **A state has its own shape,** beside the name and always at the same place in the row, and its word where there is room. A red logo is a logo. A red diamond is an error.
- **The color comes with the logo,** from the same library. One that is too dark for a black ground is made lighter, and a black logo is white. Nobody chooses colors.
- **An app that is stopped, or whose state is unknown, loses its color.** So a list shows at a glance what runs.

StarWalk icons, symbols and letters stay white.

Two questions are open:

- **More logos?** Simple Icons lacks some products that many people run at home. The drawing uses a StarWalk icon or letters for them. It also shows many logos in white, because the copy of the library on the computer where it was made has no colors. The library itself has one for each logo. A second library may have what is missing. Its licence, its size and its origin are checked before it is added.
- **A picture of one's own?** The drawing shows the upload as a proposal. It means one more parser for files from outside. If it comes, it takes PNG only, the part with few rights reads it and writes it anew, and the original is thrown away.

## 6. The brand and the look

**The marks** come from StarWalk's own brand files and are used as they are, not redrawn and without effects.

| Mark | Stands for | Where |
|---|---|---|
| The dome | StarWalk Horizon | Top left, the sign in, the first start, the browser tab |
| Two rings | StarWalk CA | Its entry in the menu, the head of its page |
| The hexagon | StarWalk, the company | The window on your own computer, which belongs to all products, and the page Instance |

Below 48 px a mark is solid, from 48 px it is made of dots.

**Type.** Geist for everything that is said: 14 px in rows and text, 24 for the title. Geist Mono for versions, images, commands and the names of settings. Geist Pixel Circle for the name Horizon and for the large headlines of the sign in and the first start, and never below 28 px. All three are under the SIL Open Font License 1.1 and come from Horizon itself. No words in capitals.

| | Value | For |
|---|---|---|
| Ground | `#000000` | Every page |
| Surfaces | `#0a0a0c`, `#101012`, `#1a1a1d` | Fields and menus, buttons, what is chosen |
| Lines | `#1f1f22`, `#2d2d31`, `#48484e` | Between rows, around fields and buttons, the same under the pointer |
| Text | `#ededed` | What one reads, and the filled button |
| Grey | `#a1a1a1` | Explanations. 8.1 to 1 on black |
| Dim | `#8e8e8e` | Times and units. 6.4 to 1 on black |
| Green | `#3ecf8e` | What runs, a server that is online |
| Yellow | `#f5cf3d` | Unhealthy, locked, a warning |
| Red | `#ef4444` | An error, a server that is offline, and buttons that remove |
| Amber | `#f5a524` | Buttons that interrupt, and nothing else |
| White | `#ffffff` | The ring around what the keyboard is at |

**One sign is our own in every chart:** the tick, a short upright line. Load, memory, disk, the steps of an update, the last 30 days, the next 90 of a certificate and the amount of log are all made of it.

**Movement** says what happened. A page is there at once. Only four things travel: the icon of an app from its row to its page, the line under the tabs, a row that takes another place, and the short map, which grows into the page Network. That takes 0.24 seconds, and a menu opens in 0.13.

Two things move for their own sake:

- **The sign in.** The light spreads along the horizon and rises above it, once, in about two seconds. From then on single points of it glint, each in its own time. It plays on the first page of the sign in, and not again on the page that asks for the security key.
- **The mark at the top left.** When one points at it, the ground is drawn and the dome rises above it, once, in 0.9 seconds. It is the movement that the mark has on StarWalk's website.

Whoever asks the computer for less movement gets the same pages, standing still.

**Never:** a glow or a color run anywhere else as decoration, cards inside cards, arrows on buttons, sections that fade in, numbers without a context.

## 7. The pages

The menu has Overview, Apps, Servers and Activity, and below them Users and Settings. Network stands after Servers once there are domains, as in the drawing. StarWalk CA stands between Users and Settings when one is connected. The foot of the menu shows how many servers are online, and who you are.

| Page | What is on it |
|---|---|
| **Overview** | Needs attention, each with its button. With domains, the network in short. Every server with load, memory and disk. Recent activity. Top memory usage |
| **Apps** | The list. Each row has the status and since when, the version and the available one, the server, the load of the last hour, memory of its limit, the last change and by whom, and the buttons: open, logs, restart, stop, more. Filters, groups, any column to sort by, several at once. What runs in Docker stands below, with **Import** |
| **One app** | Seven tabs, below |
| **Servers** | The list, and one chart for each server |
| **One server** | Load, memory and disk, disk usage, its apps, its Docker containers, its policy, and **Lock** |
| **Network** | It comes with domains. Every domain, the proxy, every server, app and container, and every open port, on one graph. Below |
| **Activity** | Everything, day by day: who, what, and how it came about: by a click, by an approval, or automatically. Each line opens to its receipt |
| **Users** | The role of each, their security keys, and when their access expires. Invite, renew, revoke. On one's own page: add and remove security keys, up to four, each with a name of its own. A role is given with the invitation and cannot be changed yet. What is done to a user stands in Activity. Only an Admin sees the list and the pages of others. Everybody has their own page |
| **StarWalk CA** | When the last list came. The expiry of the next 90 days in one strip: each certificate is renewed when it has 30 days left, so the first third stays empty, and what stands there needs somebody. The list, internal TLS, the CA's own keys and its own check. **Request certificate** |
| **Settings** | General, notifications, off-site backups, registries, certificates, and the instance: its version, its health, and what an attacker could do who took it over. Admins only. A part is there once Horizon has what it is for |
| **Add app** | From the catalog, from Docker, from a compose file, or a container image. A short form, then the window. Below |
| **Search** | What the words in the search field fit, and what Enter would do: open the first result, or press the button of the question. The commands that work today are restart, stop, start, lock and logs, and "on web-1" names the server |

**The tabs of an app**

| Tab | What is on it |
|---|---|
| Overview | Load and memory over time, its containers, the uptime of the last 30 days, its permissions and its details |
| Logs | All containers or one, the time range, search, only errors and warnings, live |
| Versions | The major version, what is waiting and until when, what is available, what is current, what ran before. Each with what one can do about it, and why one failed. The update policy |
| Backups | The backups on the server, what is in them and what is not, and **Restore** |
| Domains | Its route, below. Its domains, who has access, and the local address |
| Settings | Icon, environment variables, secrets, memory limit, updates, volumes, permissions, health check, and last the button that removes the app. Changes are a draft until you approve them. Updates move to Versions once that tab is there |
| Activity | What happened to it, and who did it |

Beside the tabs there is one page more: **the approval,** the signed text word for word, with the command that shows the same text on the server without Horizon.

**An app from a compose file.** A press on **Compose file** opens StarWalk's window, and everything happens there, in three steps:

1. **The file.** A large box to paste into. Who has the file at hand uploads it with the smaller button beneath. A `docker run` line works as well. Then the server, the name and a domain.
2. **Secrets and variables.** The window lists what the file asks for:
   - A password that only the containers use among themselves is generated on the server, and nobody ever sees it. That replaces one that stands in the file, unless one keeps it.
   - The first password for signing in to the app is generated too, and shown once.
   - A key that comes from somewhere else, such as the one of a mail service, has to be entered. Until it is there, nothing goes on.
   - Variables stand below, with the values from the file, and with one line that says what they are: not encrypted, Horizon can read them. One press makes one a secret, when its name did not give it away. A `.env` file fills in all of it at once, and more can be added.
3. **What you approve.** The containers, the domain, the volumes and the permissions, in sentences. What is **not imported,** with its line and the reason. What is not needed, because the server does it anyway. Then the security key.

The second step stands there whenever the file has any value. What cannot be read is shown with its line, and the text stays in the box. **Back** keeps what was typed. A window that was closed still has the text, and nothing that was typed as a secret.

**Why this is in the window and not on a page.** Compose files often have passwords in them. A page belongs to Horizon and has no script, so it cannot encrypt anything: what one pastes there reaches Horizon in plain text. So it was settled with topic 3 on 23 December 2026, and so it stands in the contract (C8 4.1). The window runs on your own computer. It encrypts each value for the one server that uses it. Horizon gets only that, and the text without the values that look like passwords. It costs no step, because a new app needs the window for the security key anyway. The page behind it says what comes next, and opens the window again.

**The network** answers two questions: who can reach what, and what goes offline with it. It has three sizes.

| | Where | What it shows |
|---|---|---|
| In short | On the overview | Who can come in, the proxy, and one box for each server with the logos of its apps. An app with a problem is named |
| Everything | On the page **Network** | Every domain, the proxy, every server, app and container with its port, and every open port |
| One app | On its tab Domains, as its **Route** | Its domains, the proxy, its server and its containers |

- **The short one opens the page.** A press on a server, on the proxy or on a kind of access opens it with that chosen.
- **Lines are bundled, as on a circuit diagram.** All domains with the same access share one line to the proxy, and all apps of a server share one line from it. An app with a problem colors only its own piece. So 23 domains stay readable.
- **Pointing at anything lights its whole route,** and the rest steps back. The keyboard does the same.
- **A press chooses it** and opens the details beside the graph: the route step by step, the containers and which of them can be reached, and **what goes offline with it**. For a server also its load and its open ports.
- **Every choice has an address,** so one can keep it or send it to somebody. One field finds an app or a domain, and one button shows only what has a problem.
- **It fits the window by itself.** Four fixed sizes stand beside that, for looking closer.
- **When the proxy stops,** every line behind it changes, and the page says how many domains do not respond. When a server is offline, it says that the state is unknown, and since when. It shows no old numbers as if they were new.
- **It is drawn from the configuration.** Horizon measures no traffic, so the graph shows none. Lines from app to app are left out, because one app cannot see another. Lines between the containers of an app are left out too, because the configuration does not say who talks to whom.
- **It fits from one app to sixty.** With more than 36 apps each is one line, and the server that is chosen opens in full.

**The whole network keeps a page of its own, and both maps come together with domains** (his decision, 25 Dec 2026). On the overview one only looks whether something is wrong, and for that the short one is enough. "What can be reached from the internet?" and "What goes offline with this server?" need the room of a page. But today the product has no domains and no proxy, so there would be almost nothing to draw. Until it has them, the menu has no entry Network, the overview has no map, and the servers stand directly below **Needs attention**.

**Security keys.** A person has up to four. A new key counts in two places: Horizon, for the sign-in, and the policy of each server, for approvals. Horizon cannot write there. In the drawing StarWalk does it over SSH from the person's own computer, as it does when a server is added. The last key cannot be removed. With only one key the page says what happens if it is lost.

**StarWalk's window** stands on your computer and not in the browser. It says in sentences what you approve. For a change it shows only what is new, the old value beside the new one. The whole text is one press further. Then you touch your security key.

**A server's key is checked once, in the window.** The first time a computer has to do with a server, the window shows a command. You run it on the server and paste what it prints. The window compares that with the key that Horizon has. It goes on only when the two are the same, and it does not show the other one. There is no button that says "they match", because one can press that without looking.

**To remove an app** you press the red button at the foot of its settings. Nothing happens yet. The window says what goes offline, and asks about the data only when there is some. The data stays unless you choose otherwise. When you choose to delete it, the foot of the window gets a hatched edge, which means that nobody can bring this back. The last button names what it does: **Remove app**, or **Delete app and data**.

**An app that did not start** keeps its page, with the reason and the button **Add it again**. The name can be used again at once. The name of an app that was removed stays taken for a day, so that an old approval cannot bring the app back. The page says until when.

**On a phone** everything can be looked at, and every daily action works. Nothing can be approved there, because the signature is made on your computer (C8). The phone says so, and what you chose waits for you.

## 8. What is different from what was approved in December

| Approved then | Now | Why |
|---|---|---|
| A menu with home, proposals, projects, monitor, audit, keys, policy and people | Six entries, and two more when there is something behind them | An app is approved once, so there are no daily proposals to manage. Load stands where the app and the server stand. Keys stand with the user, the policy with the server |
| Organisation, project, environment, resource | Servers, and apps on them | With 3 apps nobody wants to open three levels. The environment is shown in the row, and the list can be grouped by it |
| A bar about trust at the foot of each page | One small line in the menu: how many servers are online | What is always true tells nobody anything. When it is not true, it is the first thing on the overview |
| The fleet as a star chart | A list with charts | One finds a server faster in a list |
| A star of dots as the logo | The dome | The star was made up. The dome is the mark of this product |
| StarWalk CA, always in the menu | The same page, and it comes into the menu with the CA | Many begin without one. It belongs to phase 2 of the roadmap, so it is marked as a proposal |

**What stays:** the black ground, white actions, thin lines, Geist, the tick gauges that turn yellow and red, green for what runs, no accent color, and pages without any script.

**Where today's pages go**

| Today | Then |
|---|---|
| Home | Overview |
| Apps, one app, its logs | Apps, one app, its tab Logs |
| Proposals, and the forms for a deploy and a removal | Gone. What waits for a second person stands on the overview and at the app. Your computer writes the approvals (C8 5) |
| Servers, one server, adding and removing one | The same. Its policy is a tab there, so the page Node policy goes. An Auditor sees no servers, and has a list of the policies instead |
| Audit log | Activity |
| People, adding a person, a new package, a new password, removing a person | Users |
| Keys | With each user, and under your own name |
| Sign in, first sign in, setup, errors | The same steps in the new look |

## 9. Every state has a word, a shape and a color

Green runs. Yellow needs a look. Red is broken or offline. Grey is stopped, or nobody knows (his decision, 25 Dec 2026).

The drawing shows the common ones. `failed`, `done`, `wants_more`, `gone`, a server that still has 0.1.0, the rare states of a server and a CA that has gone silent stand only in this document.

**An app** (C6 6)

| State | Shape | Words |
|---|---|---|
| `running` | Green, a dot | "Running", and for how long |
| `starting`, and every action that is being carried out | White, a turning ring, and the steps as ticks | "Updating to 2.4.0", "Restarting", "Rolling back" |
| `stopped` | Grey, a ring | "Stopped", by whom and when |
| `unhealthy` | Yellow, a triangle | "Unhealthy", for how long |
| `failed` | Red, a diamond | "Error", since when, and the last line of its log |
| `done`, an app that runs once | Grey, a ring | "Completed", and when |
| Its server is offline | Grey, a dashed ring | "Unknown", with the name of the server |

**A version** (C2 3.8, C6 6)

| State | In the list | On the tab Versions |
|---|---|---|
| `ready` | "2.5.0 available", and **Update** | **Update** |
| `waiting` | "2.5.0 in 2 days" | "Available in 2 days", and **Update now** with the security key |
| `wants_more` | "2.5.0 needs approval" | The permissions it adds, and **Review** with the security key |
| `next` | Nothing | "Major update", and **Review** with the security key |
| `not_again` | "2.5.0 failed" | The reason, the log, and **Retry** with the security key |
| `gone` | "Withdrawn by its publisher" | The same |
| None of them | "Up to date" | |

**A server.** Online is the green dot, offline the red diamond, locked a yellow square.

| State | Words |
|---|---|
| Reports | "Online", and when the last report came |
| Silent | "Offline for 4 min", and three things to check, in their order. Its apps may still run, and the page says so |
| Locked | "Locked 12 min ago." Its apps have no daily buttons until somebody unlocks it with a security key |
| `quarantine`, `policy_invalid`, `no_policy`, a wrong clock, a certificate that expires soon, a registry that refuses, a disk that fills up | One sentence that says what it is and what to do, under Needs attention |
| It still has 0.1.0 | "Outdated agent", with the command that updates it. Its apps are listed without buttons |

The order under **Needs attention:** an offline server, an app with an error, an unhealthy app, an update that was rolled back, a disk that fills up, a lock, a request that waits for your approval, a certificate that the CA cannot renew, updates that are available, access that expires.

## 10. Narrow windows, the phone, the keyboard

- **From 1280 px** everything is there. Below that the menu shows only its icons. As it gets narrower, the last change goes first, then memory, then load.
- **Up to 960 px** the short map runs from the top to the bottom, and up to 900 px the page Network does too. There a sign before each container says who can reach it. What one chooses takes the place of the graph.
- **Up to 760 px** the menu stands at the bottom with five entries. Network stands under **More**. A row shows the name, the status and the version, and its other buttons are behind one. Tabs stand in two rows, and none is hidden at the side.
- **With the keyboard alone** every page can be used, in the order one reads it, and one always sees where one is.

## 11. How it works without a script

The pages have none, today and in this plan (`docs/design.md` 15).

| What one sees | How |
|---|---|
| Filters, sorting, tabs, a range of time, search | Links and forms. Each view has an address that one can keep |
| The network, in short and in full | SVG that Horizon draws, and CSS. Rows and lines come from the same fixed numbers, so nothing is measured in the browser. The route under the pointer is `:hover`, `:focus-visible` and `:has()` |
| What is chosen in it, its problems, its size | Links. The size is CSS `zoom`, and "Fit" is a container query |
| The graph stays where it is when one chooses something | The link ends with `#` and the name of the card. The browser scrolls to it and keeps it clear of the details (`scroll-margin`). Not tried yet |
| The sign in and the mark that move | CSS animations. A setting of the computer switches them off |
| Menus, and the question at Stop | The browser's own `popover`, placed by CSS |
| The hatched edge, and the dim button until a name is right | `:has(:checked)` and `:has(:invalid)` |
| Choosing several rows, with their number | Checkboxes, `:has(:checked)` and a CSS counter. "Select all" is a link |
| The choice of an icon | A page with a form and links. 160 icons at a time |
| Charts, and the value under the pointer | SVG that Horizon draws, and CSS |
| The steps of an update, a log that follows | A page that Horizon keeps open (11.1) |
| Numbers that stay fresh | The page looks again by itself every 30 seconds. One where something is typed never does. So the search in the top bar is a link that looks like the field. The field itself is on the page of the search, in the same place |
| Seconds that count | A CSS counter |
| Movement between two pages | `@view-transition` |
| The answer after a press, an error at its field | Horizon writes it into the next page |

**What cannot be done without one,** said now and not at the end:

- No button copies something. One press on a command marks all of it.
- A choice in a form counts after **Save**. Where one press has to be enough, the choice is a button.
- The bar at the foot of the settings of an app is always there, because a page without a script cannot see the first change. It has another color, the word **Draft** and the button **Discard** once a draft is saved.
- No keys for single actions. The search field takes their place.
- The graph cannot be dragged, and the wheel of the mouse does not zoom it. It scrolls in both directions, and links change its size. A script could do both. My view: that is not worth the first script.

### 11.1 A page that is kept open

1. You press **Update**. The browser sends a form with the session's token, as today.
2. Horizon passes the click on and answers at once with the app's page. If the server is not connected, the page says so, and nothing is kept for later (C5 7.1).
3. It does not end that page. For each step that the server reports it adds one short line at the end, and the stylesheet fills the ticks by the lines that are there.
4. The receipt ends it. The last line asks the browser to look again, and the finished page has the new version.

Its rules:

- It has a word at least every ten seconds, the same again if nothing changed. When none has come for half a minute, the page says so by itself, with a link to look again. So a cut line never looks like progress.
- It is open for at most five minutes, then it follows itself and goes on where it was.
- One person has at most four. A browser opens six connections to one address, so two stay free for the next press. A fifth page looks again every three seconds instead.
- Before each word Horizon checks that the session still holds.

### 11.2 Rules for the build, from trials

1. **What can be pressed never travels.** While something moves between two pages, the browser shows a picture of it, and a picture takes no press. In one trial menu, bar and page all travelled, and each press within 300 milliseconds was lost.
2. Each page names its last piece in its head (`<link rel="expect" blocking="render">`). Otherwise two browsers paint what has come first, and what should travel is lost.
3. The lines of a page that is kept open lie on top of each other, and the newest covers the rest. `:last-child` does not work before the page ends.
4. Such a line stands inside the thing that it moves. As a neighbour it moved nothing in Safari's engine.
5. What was pressed is found by the pointer, then by the focus, then by the address. A browser can forget the pointer at the moment when it takes the picture of the old page.
6. The stylesheet and the fonts carry their digest in their name and stay in the browser for a year. After an update an old stylesheet met a new page in one trial.
7. A rule with `:has(:hover)` needs a second one beside it, `:hover` on the element that carries the `:has()`, with a value that is inherited. Otherwise Safari's engine does not apply it when the mouse comes from outside. And what appears on `:hover` in place of something else has a ground of its own, so that two texts never show through each other.
8. Edges of what a line leads to are drawn with `box-shadow` and not with `border`. A border is rounded at other sizes of the page, and rows moved up to 4.7 px away from their lines.
9. What stands at another place on the phone is written twice, and CSS shows one of the two. When it is only moved by CSS, the Tab key still follows the old order.

## 12. What it needs that is not there yet

The drawing shows what the tool should be able to do. Some of it no server can tell today. Nothing of version 2 is built yet, so each of these is cheap now and costs more later.

**In the contracts.** Contracts revision 24 has the exact text for all of them, as its points A to I. It was approved together with this design. So the table says how it was before that revision.

| | What the drawing shows | What is missing |
|---|---|---|
| 1 | The steps of an update | The report does not say at which step an app is (C6 6) |
| 2 | Steps as they happen | The helper answers 12 reports a minute, and Horizon may ask for 30 (C10 4.5, C5 10) |
| 3 | A screen that is left alone signs out | A page that looks again by itself would keep the session alive for 12 hours (C7 7.2) |
| 4 | The load of each app and each container, and the number of cores | The report has the load of the server and the memory of an app. The helper can read the rest from the same counters |
| 5 | How far a step is, "30 of 58 MB" | The report has no number for it. A server can know it for a download and for a copy (tried on 25 Dec 2026). Where it does not, the step has no number. It never guesses |
| 6 | A day of log, with the time of each line, from all containers of an app together | A server keeps 64 KB for each container and answers at most 1,000 lines, from one container, without times (C6 7.1, C9 9.1) |
| 7 | The size of each volume | The report has one number for all data of an app |
| 8 | Settings changed on a page and then approved in the window. An app chosen on the phone and approved later | A draft is a compose file today (C8 5). It has to hold single changes too. The window shows every one of them again, and what the window shows is what gets signed |
| 9 | The approval of an app, at any time | Horizon deletes a request 30 days after it has ended. It has to keep the one in force for as long as the app is there |

Two logs stay smaller than in the drawing. That of a container in Docker has no search and no chart, because Docker would have to read its whole log for them. That of an app which 0.1.0 started stays at 64 KB until its next change. **Download** gives the lines that the page has, at most 1,000.

**In Horizon alone**

| What the drawing shows | What is missing |
|---|---|
| Load, memory, disk and status over time | Horizon keeps only the newest report of each server. Point J of revision 24: one value a minute for a day, and one each quarter of an hour for 30 days. For 24 apps on 4 servers that is about 260,000 numbers |
| An icon for each app and each server | The choice, a library and a name, is one row for each. It is forgotten when the server is disconnected. The libraries ship with Horizon |
| A description of an app and of a server | A line of your own words. It is a note for people and never part of an approval |
| Full names, and names for keys | A person has one short name today, and a key has none |
| From where somebody signed in | Not kept today |
| The time zone, and how long one stays signed in | Both are fixed today: UTC, and 12 hours. A shorter time can be a choice, a longer one cannot (point K of revision 24) |
| The last line of the log of an unhealthy app, under Needs attention | Horizon asks for the log once when an app becomes unhealthy or fails, and shows the line only to people who may read logs. It takes the newest line that speaks of an error, or else the newest one, and says how old it is. It keeps that one line in memory, until the app has recovered |

**From the CA.** Its page needs the signed list, the way it is sent, and the fetching of requests. Those are requests 1, 2 and 4 in `docs/core-contract.md`, and none of them is agreed yet.

**Decisions of their own.** These parts are marked "Proposal" in the drawing. A yes to the look is not a yes to them.

| Part | What is open |
|---|---|
| Domains, access, the proxy, and with them the network in all three sizes | Every app is reached at 127.0.0.1 on its server today. Who runs the proxy, how access for signed-in users works, and whether an app may open a port to the network is not decided. That the network has a page is decided. It waits for these answers |
| Adding a security key to all servers at once | Today root adds the line to the policy of each server by hand. The drawing does it over SSH from one's own computer. Horizon never can |
| The catalog | Where its entries come from, and who checks them |
| Off-site backups, notifications | Which services, and whose keys |
| The page of StarWalk CA | Requests 1, 2 and 4 above |
| Secrets, and with them the step before an app is installed | How a value is encrypted for one server, and how a server generates one. Until that is decided, a value that looks like a password is held back (revision 23, 10.6), so an app that needs one cannot be added in this way |
| A picture of one's own as an icon | One more parser for files from outside (section 5) |

## 13. What was tried, and what was not

**On the drawing,** 25 December 2026, with everything in this text:

- 57 whole stories with real presses and typing, at 1440 and at 390 px wide: a compose file that is pasted, gets its secrets and is installed, one with a mistake in it, one with a password that does not look like one, an app that is updated, followed and rolled back, one that is removed with its data, a server that is locked, a user who is invited, a security key that is added and taken away, a route that is lit and opened on the graph. All end as they should.
- Every kind of button on every page pressed once, about 2,250 presses in each of three browsers: Chromium, Firefox 162 and Safari's engine. In Chromium also in the other five situations and on the phone. What does nothing does so rightly: the choice of an access that is set already, and dropping changes where there are none.
- Every page at 44 widths from 320 to 2560 px, and the other five situations at four of them. Nothing is too wide, nothing lies on a button, no word is cut.
- Each action has one icon and one color on every page, and no page has more than one filled button. That was read from about 800 pages and windows.
- The lowest contrast of any text is 4.76 to 1. A walk with the Tab key through the pages and through 19 of StarWalk's windows took 1,311 steps. Each was visible, in the order one reads, and none left a window.
- Lines and boxes of the network pointed at and pressed with a real mouse in the three browsers, in full and in short.
- Five compose files as their makers write them and one `docker run` line, from paste to a running app. Nine broken texts, each refused with its line.
- It asks for nothing from outside. With less movement nothing moves.
- The light of the sign in keeps the browser's main thread busy for about 18 milliseconds of each second on a wide window, and for 49 at the size of a phone.

**What the trials found:**

- Safari's engine does not see `:has(:hover)` when the mouse jumps from outside onto a line, and that is so after every new page. Two texts then lay on top of each other. The way out stands in 11.2, rule 7.
- No check had ever looked into StarWalk's windows. The first one that did found a box that did not show that the keyboard is in it.
- A value from the file that somebody changed in the window did not reach the signed text. The old one was signed. The product needs a test for exactly this (14, point 5).
- A file in which nothing looked like a password went straight to the approval. Now the step with the values always comes first.
- With the server offline, the network page first said that its domains had stopped responding, and showed the load of the last report as if it were new. Nobody knows either. Now it says so.

**Not tried:**

- **These pages without a script.** The drawing has one, because it is a drawing. The ways of section 11 were tried in all three browsers with an earlier drawing, and only three of them: moving between pages, a page that is kept open, and a page that looks again. The others are known to work in these browsers, and nobody has put them together yet. The one to try first is the graph: whether it stays where it is when one chooses something, with a page that is loaded anew.
- Whether **Continue in StarWalk** can open the window in one press. The browser first sends the form and then has to follow a link of another kind, and our own rule for forms may forbid that. If so, it is two presses.
- A real screen reader, a real phone, Windows, the colors that a person forces in the system, a slow line.
- More than 60 apps. From 100 on the list would have pages, and those are not drawn.
- The installer is not drawn yet. The steps of the first setup were made in the product itself: the six steps on the left, one of them on the right, and large headlines on the first and the last page only. The error pages were made in the product itself: the mark, what happened, and one way on. They have no menu, because they have to be there when a database is not.

**Weight.** The overview with 24 apps on 4 servers has 129 KB, and 45 of them are the short map. With 60 apps it has 164 KB, with one server 55. The page Network has 120, 179 and 45. The list of apps has 208 KB with 24 apps and 418 with 60. The stylesheet has 125 KB. Packed they would have 29, 21 and 13, then 24, 26 and 10, then 30 and 39, and 26. Horizon packs nothing today. Packing a page that holds a secret token beside words from outside has a known danger, so it is looked at on its own before anybody switches it on.

## 14. How it would be built

After his yes, and in the order of `docs/plan-0.2.0.md`. The pages come first, against made up servers, so that he can press the real thing before the servers can do it all.

**Done when:**

1. Tests in Rust read every page in every state of section 9 and find one title, at most one filled button, each action with its own name, icon and color, no script, no inline style, nothing from another address, a token in each form, and words for a screen reader at each icon.
2. A press is answered with a page within 100 milliseconds on the test machine, and with the server's answer within 2 seconds.
3. Every path has been pressed in the three browsers, from 320 to 2560 px, with the mouse, with the keyboard alone, and with less movement.
4. What the product cannot do yet is not on the page.
5. A test types a value into every field of StarWalk's window and finds it, and no older one, in the text that is signed. A secret stands there by its name only.
6. Rohan has pressed it and says that it is right.

## 15. What an attacker gets, if this is done badly

| If this is wrong | They get |
|---|---|
| Somebody takes the icon of an app for a proof | A press on the wrong app. Anybody who may change an app can give it the logo of another. So the name always stands beside the icon, and the window says in words what is approved and shows no icon |
| Somebody takes the network for a check of the network | A port that stays open because no line leads to it. The graph shows what Horizon knows from the configuration. What root opens on a server by hand is not on it, and the page never says that something is closed |
| Somebody takes "what goes offline with it" for complete | A server that is switched off although something else needed it. The page names domains, which Horizon knows. It does not say that nothing else depends on an app |
| Old numbers of a server that is offline | A decision on a state that is long past. They are not shown as current, and the page says when the last report came |
| The box for a compose file moves to a page | Horizon has every password that people paste, and so has whoever holds Horizon at that moment. The box stands in StarWalk's window |
| A password in the file is not seen as one | It goes to Horizon and into the approval as a variable, in plain text. The window shows secrets and variables apart before anything leaves the computer, says that Horizon can read the variables, and makes one a secret with one press |
| A page of Horizon that asks for secrets | Every secret that people get used to typing there. So no page ever does, and one that does is not ours |
| A new domain is open to everyone from the start | An app on the internet that was never meant for it. A new domain begins with signed-in users only, and more than that needs the security key |
| Horizon could add a key to the policy of a server | Approvals in somebody else's name, so everything. Only root on the server can add one. The page says so where a key is added |
| The window shows one value and signs another | An app that starts with something nobody chose. What is signed is made from what the window shows, and a test compares the two |
| Text from a server or an image reaches a class, an address or a drawing | A page that shows something else than what is true. Horizon writes these from fixed lists of its own, and text stays text |
| A draft that was changed on the way | A person who approves more than they chose. The window reads the draft anew, shows each change beside the old value, and signs only what it shows |
| Search that acts | An app that stops because somebody followed a link. A link only leads to the question. The press after it is a form with a token. The button has the focus only when a page of Horizon led there, so that nobody is led to it by another site while they press Enter. An app on a neighbouring domain counts as another site |
| A description in somebody's own words | A sentence that sounds like the product. Descriptions are plain text, short, and never stand where a page says what is true |
| The last line of a log on the overview | A secret that an app printed, in front of somebody who may not read logs. The line is shown only to those who may. Horizon now reads the log of a failing app without anybody asking, so what that app printed last is on its host for a while, as after any other reading of a log |
| The age of the CA's list | Certificates that look fine and are not, because the list is a week old. The page says when the list came, and a CA that has gone silent stands under Needs attention |
| Kept numbers | A disk that a server fills with reports. Each server and each app has a fixed number of rows |
| The limit of pages that are kept open | One browser that takes all connections, so that nobody else reaches the lock |
| The check before each word | Somebody whose access was revoked a minute ago and who goes on watching |
| The rule about use of a session | Twelve hours at a screen that somebody left, instead of 30 minutes |
| A taken Horizon | Pages that lie, as before. They may look calm while something is wrong, and the graph may leave out a line. Nothing on a page is a proof: the window on your computer says what a touch approves, and `sw receipts` checks what happened without Horizon (C6 13) |
