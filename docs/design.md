# Design: StarWalk Horizon

Rewritten by the dashboard agent on 18 Dec 2026, after Rohan set the goal. Everything here is a **proposal** for Rohan's approval, except lines marked **agreed**. The bar is starwalk-ca's own security model, summarised in `docs/reference/core-security-model.md`.

**Changed on 24 Dec 2026, and not built yet.** Rohan approved contracts revision 23, and with it the wording of ten rules: asked "Do you approve contracts revision 23, points A to J?", he answered "Approve it". They are in The one idea, in sections 3, 4, 7, 9 and 15, and in the few lines elsewhere that said the opposite. What release 0.1.0 does is in [this file at the tag `v0.1.0`](https://github.com/Starwalk-Datacentre/starwalk-horizon/blob/v0.1.0/docs/design.md).

## What it is

**Agreed** (Rohan, 18 Dec 2026): a full management platform in Rust that does what Coolify does (servers, applications, databases, services, domains, TLS, deploys, logs, backups), with StarWalk CA built in, held to a stricter security model and workflow than any existing tool, with everything behind mTLS.

This repo was a read only CA viewer until 18 Dec. That viewer is now one module of the platform.

## The one idea everything rests on

In Coolify, the dashboard holds every server's root SSH key and sends shell scripts. Take the dashboard and you own every server.

starwalk-ca solved this for certificates: the control plane can only call a few fixed verbs, and the node decides what runs. But a platform must deploy, and "deploy this image" is running code. Fixed verbs alone do not save us: a taken platform could deploy a malicious image through a perfectly fixed `deploy` verb.

So the platform holds **no authority**. It is a coordinator and a viewer:

- **People hold authority**, in hardware keys: a security key, or a key in the computer's own chip that asks for a fingerprint each time. What an app is and may do on a node is an **approval** signed by an admin's hardware key, with a touch.
- **Inside an approval a click is enough.** The node takes a click from Horizon for a fixed list of daily actions. A click carries a verb and a name and nothing else. It never adds a power and never loses data.
- **Each node holds the rules**, in a root owned policy file written by the node's owner: which admin keys may sign for which apps, how many signatures production needs, and which clicks the node takes.
- **The node verifies** every approval and every click against its own policy before doing anything, in the root half of its software, and runs only fixed verbs, the way `ca-agent` does.

The promise: **a taken platform can run nothing on a node that its owners have not allowed. It can start, stop, restart, update and undo what they have allowed.** It can also show false data, withhold or delay work, and read what nodes report to it. Section 9 says exactly what it gets.

## 1. The machines

| Machine | Holds | Listens | Connects out to |
|---|---|---|---|
| **Horizon host** | Its own TLS key, its link key once a CA is paired (section 6), the database (SQLite), signed intents waiting for nodes, encrypted secrets it cannot open, reports from nodes | Yes: two ports, both mTLS only, one for people and one for node agents (section 2). A third one, for the CA, only while a CA is paired or being paired (section 6). During first run only, a setup program on loopback (13.3) | Nothing |
| **CA host** (starwalk-ca, unchanged rules) | CA keys, export key | No. Never | Nodes (as today), and the Horizon host |
| **Node** | Its apps, its own keys, its policy file, the platform agent | Only what its apps publish | The Horizon host (agent, mTLS) |
| **Admin's machine** | A hardware key, a client certificate, the `sw` CLI | No | The Horizon host |
| **Build host** (later phase) | Source checkouts, a build signing identity | No | Git, the image registry |

Rules:

- The CA host only does CA work. It never runs the platform, and the platform never runs on it. **agreed** (master plan principle 2)
- The CA never listens. It pushes its snapshot to Horizon and fetches signed requests from it. **agreed** (18 Dec, "it polls for the stuff then and get the reqs and responds back itself")
- The Horizon host holds no credential that logs in to a node or the CA. Nodes connect to it, not the other way round.
- A first install may put Horizon and one node on the same machine (single machine mode, 14.5). **agreed** (18 Dec, "Yes, one machine"). The claim for that machine is narrower, and said so. A CA host is never shared.
- Build hosts and run hosts are different machines. Production nodes never build.

## 2. Everything behind mTLS

Two listeners, two private CAs, and neither trusts the other. A paired CA has a port of its own, which trusts one key. No outside party is in the trust path.

| Who connects | With | Certificate issued how |
|---|---|---|
| A person's browser and `sw` CLI | A client certificate, CN the person's name, then a login (section 13) | The access CA on the Horizon host, as a package the admin hands over. Later, optionally, starwalk-ca |
| Platform agent on a node | A client certificate, CN `node-<name>` | An ordinary starwalk-ca certificate pushed to the node by `ca-agent`, renewed like any other. Until agents are moved to a CA, Horizon's own agent CA (14.4, agreed) |
| Horizon's people facing listener | A server certificate | The access CA |
| Horizon's agent facing listener | A server certificate | starwalk-ca: the Horizon host is enrolled with the CA like any node. Until agents are moved to a CA, Horizon's own agent CA (14.4, agreed) |
| The CA, once it is paired | Its link key, and no certificate | The CA makes it. Root compares one fingerprint at pairing (section 6, C11) |

A client without a valid certificate fails the TLS handshake and sees nothing, not even a login page. After the handshake a person still has to log in, so a certificate alone opens nothing. A person's certificate cannot talk as an agent, and an agent's cannot open the UI.

One exception (Rohan, 26 Dec 2026, with contract C11): while root pairs a CA, for at most 15 minutes, the link port takes one message from a program it does not know, and answers with a number.

What mTLS does not do: it does not hide anything from someone who has taken the Horizon host. That is the job of section 3 and section 5. Public claims stay narrow.

## 3. Approvals and clicks: how anything changes

An **approval** is a signed document. It says what one app is and what it may do on one node: its containers and images, its settings, folders and ports, and what it may use of the server. A person makes it on their own computer. Only a person with a hardware key can sign it.

The format is frozen in `docs/contracts/intent.md` (C2). It has the name `starwalk-intent`, from the older word for an approval: a strict text document with an id, a node, an app, an environment, a generation, creation and expiry times, an action and its typed fields.

- **Signed with SSH signatures** (`ssh-keygen -Y sign`, namespace `starwalk-intent`) from a hardware key. That is a security key, or a key in the computer's own chip that asks for a fingerprint each time. Admins already know these keys, and OpenSSH can sign with no StarWalk code at all. The node requires the user presence flag (a touch), and can require a PIN.
- **Signed in StarWalk's own window or CLI on the admin's computer, never in a browser page Horizon serves.** The program says in plain words what is new, shows exactly the bytes it is about to sign, and signs. In a browser, the page that shows you the approval is served by Horizon, so a taken Horizon could show one app and have you sign another. A local program closes that gap. This also keeps the web UI free of script.
- **A name, not a digest.** People approve a name and a version line, such as `postgres` and `16`. The node finds the digest itself and writes it in its receipt. It takes a new version only after it has known it for some days, and only if it wants nothing new.
- **A click for daily work.** Start, stop, restart, update, undo and a copy of the data need no signature, because they add nothing. The node checks each click against the approval in force and its own policy, and counts them (C2 9). Putting old data back takes a signature, because what was written since is lost.
- **Replay is refused** three ways: the id is remembered by the node until expiry, the approval expires, and the per app generation only goes up. A taken Horizon cannot replay yesterday's deploy or roll back to an old signed one. A click works once and lives two minutes.
- **Two person rule** for production: the node's policy can ask for signatures from two different admins.

## 4. The node: agent, policy and verbs

Modelled on `ca-agent`, with the same split.

| Part | Runs as | Does |
|---|---|---|
| `starwalk-node` | an unprivileged user | Connects out to Horizon over mTLS. Carries approvals, clicks and bundles to the helper, and receipts and reports back. Decides nothing and never runs a command from the network |
| `starwalk-node-priv` | root, reached through a systemd socket (C9 9), not sudo | Verifies every approval, click and bundle itself (C2, C4), and signs the node's reports and receipts. Fixed verbs only. Builds every unit file and container config from root owned templates on the node and the verified approval's typed fields |
| `/etc/starwalk-node/policy` | root owned, 0644 | Admin public keys, their scope (which apps, which actions), the number of signatures and the daily clicks per environment, allowed registries, what an app may use of the server and which folders it may be lent, the image signer identities trusted for builds, resource ceilings |

Verbs fall in four classes, and the class decides who may ask:

| Class | Examples | Who may ask |
|---|---|---|
| Read | status, inventory, logs (bounded), metrics, facts about an image | Horizon, over the agent's mTLS session |
| Daily | start, stop, restart, update inside the approved version line, undo one step, make a copy | A click from Horizon, where the node's policy takes it for that environment |
| Change | a new app, another image, version line, setting, folder, port or access, putting old data back, removing an app | An approval, signed by an admin's hardware key |
| Owner | change the policy, add an admin key, widen limits, open the server's own Docker or network to an app | Only root on the node, by hand. Never over the network |

The installer, which root runs, writes the first rules of a new node: the daily clicks, the six small accesses, and lending from `/mnt`, `/media` and `/srv`. Root can switch each of them off. A signed policy bundle can narrow them and never widen them.

Containers run under **rootless Podman with systemd units**, one user per app. No Docker socket, which is root on the host, no `--privileged`, no host network, no host paths outside a per app directory, unless the node's policy names them. The policy has names for six smaller things: a view of containers, a Docker of the app's own, rights over the app's own network, an address in the home network, one device, and all rights inside its own walls. The server's own Docker and network need root's switch, for each server. An app never runs as the server's root.

No shell and no free form command reaches the node. What an app starts inside its own container is part of what people approve.

A node runs images **by digest only**, from registries it allows. While an app moves over, its image may come from the node's own Docker. An image from a build host must carry a signature from a trusted build identity before it is deployed without a person (later phase). Fail closed: a new version that does not pass its health check is taken back on the node, together with its data, and a group of nodes stops at the first failure.

## 5. Secrets

- The admin's CLI encrypts each secret to the **target node's public key** (HPKE, X25519) before it leaves the admin's machine. Horizon stores only ciphertext it cannot open.
- The node decrypts at deploy time and hands the secret to the app as a systemd credential or a file, never on a command line, never in a log.
- Credentials live where they are used. Backup storage keys, registry pull tokens and DNS tokens sit on the nodes that use them, encrypted the same way. Horizon never holds one.
- Database backups are encrypted on the node to an **offline backup key** before upload. A taken Horizon or storage bucket gets ciphertext.

## 6. Where the CA fits

The CA is a peer, not a part of the Horizon host.

- **Seeing**: the CA pushes its signed snapshot to Horizon on a timer: certificates, nodes, routes, expiry, doctor. Contract C11 (`docs/contracts/ca-link.md`), approved by Rohan on 26 Dec 2026, says how. Root pairs the two once, by a string and a fingerprint. Horizon answers with a status number and can ask the CA for nothing. Each side has a link key. Horizon's signs no certificate and no request, and gives no power.
- **Asking**: an admin signs what a CA is asked for, with a touch, and Horizon keeps it until the CA fetches it. The CA checks the admin against its own list, the dates and the generation, and never does what Horizon alone says. A server gets a standing permission for fixed names, makes its own key and renews by itself, and the CA needs no access to that server. Contract C12 (`docs/contracts/ca-requests.md`), approved by Rohan on 27 Dec 2026, says how. The root key, the intermediate, trust, failover, the list of admins, profiles, backup, updates and the pairing stay with root on the CA host. Neither C11 nor C12 is built yet. The plan is `docs/plan-0.3.0.md`.
- **Using**: every internal link the platform sets up is mTLS from starwalk-ca: proxy to app, app to database, and agent to Horizon once agents are moved to the CA (14.4). People reach Horizon with access CA certificates (section 13). Public certificates for internet domains come from ACME **on the edge node itself**, so their private keys never leave it. Coolify's dashboard reads `acme.json`, private keys included. Ours never sees one.

## 7. What is parsed where

Same rule as core: everything from a node is hostile.

- Agent reports are bounded (size, time, line length), control characters removed, and parsed in a separate low privilege process, never in the process that serves web pages.
- The CA's snapshot is checked against its signature before it is parsed, in that same separate process.
- A compose file is read only on a person's computer, by a part of `sw` that has no keys and no network.
- Horizon never connects to a registry. The node asks it, in a program of its own that has the network and no files or keys (C10 5.1). What the server's Docker answers is read by a process without rights, files or network (C10 5.2).
- The web process only reads Horizon's own database. Every string from a node or a snapshot is shown as text, never as HTML.
- Every parser of outside input is fuzzed.

## 8. The web UI

Server rendered, **no JavaScript**, strict CSP (see `docs/ui-direction.md` and the mockup). The browser views and clicks. A new app or a change is made and signed on the person's own computer, in StarWalk's window or in the CLI. Live views (log tail, deploy progress) stream as server sent HTML, not script. Plain HTML forms with CSRF tokens, every request re-checked against the client certificate and the session.

## 9. What an attacker gets

| If this happens | They get | They do not get |
|---|---|---|
| Someone on the network | Nothing readable: mTLS everywhere | |
| A browser without a valid client certificate | A failed handshake | Any page |
| Someone who knows a person's password | Nothing: the login cannot be reached without a certificate | The login page |
| The Horizon host, root included | Inventory, status, what nodes report (logs included), the CA snapshot, ciphertext of secrets, the access CA key (it signs only certificates for Horizon's own front door), and the link key, which can take snapshots in Horizon's place. The settings and files of apps, until secrets are sealed to a node as section 5 says. The power to delay, withhold or lie on screen, and to lock a node. Clicks where a node takes them, up to its limits: start, stop, restart, update and undo what its owners have allowed | A new app, image, version line, setting, folder, access or port. Any command of its own on a node. Data deleted or put back to an old state. A sealed secret in plain text. Any CA action without an admin signature |
| Horizon and the publisher of an image together | A bad version runs after the waiting time, with what that one app was allowed | More than that app was allowed. It can be seen for as long as it waits |
| A registry, or the way to it | Can hold a version back, or offer a bad one, as a publisher can | An image that a digest names cannot be changed |
| An app that breaks out of its container | One ordinary user of that node: its own data, its passwords, the folders lent to it, and what every user of the server can read | Root on the node, another app's data |
| An app with the server's own Docker or network | The server. Nothing is held back here, which is why root switches it on for each server and each update of such an app takes a touch | |
| A node, root included | That node's apps, secrets and certificates | Other nodes, Horizon (beyond sending it bounded junk), the CA |
| An admin's laptop | Their client certificate, which still faces the login, and then only the right to view and to click | Approvals: those need the hardware key and a touch |
| An admin's hardware key, with PIN and touch | What that admin's scope allows on each node's policy | Production changes where two signatures are required |
| The build host (later phase) | Auto deploy of its images to environments whose policy trusts it | Production, if production requires a human approval of the digest |
| The CA host | What core's security model says | Deploys, secrets |

What this design cannot protect against: an admin who signs a malicious approval, a node owner who writes a careless policy, and a taken CA host (core's own table applies).

## 10. Deliberately not in the platform

From Coolify, left out on purpose: the browser terminal, any free form shell or command field for a node, root SSH from Horizon to anything, building on production nodes, Horizon reading private keys. Each has a safer replacement above, or none.

The Docker socket and the options of `docker run` were in this list until 24 Dec 2026. Now an approval names what an app gets instead (C2 3.7), and the server's own Docker needs root's switch.

## 11. Open questions for Rohan

1. **The approval flow.** Approvals in the `sw` CLI with a hardware key, not in the browser. Answered 18 Dec by Rohan: "Terminal only (Recommended)". Since revision 23, in StarWalk's own window too. Still never in the browser.
2. **Container runtime.** Rootless Podman with systemd units, no Docker. Agree, or must Docker be supported for customers who already run it? Answered with revision 23: Podman runs the apps. Docker that is already there is shown, and its containers can move over.
3. **Compose files and the service catalogue.** Coolify's one click services are compose files. My view: support a checked subset (no privileged, no host mounts, no socket), translated into our own units. Agree? Answered with revision 23 for compose files: they become an approval, and what needs a special access says so (C2 3.7, C8 5.4). The catalogue is still open.
4. **Logs on Horizon.** Logs can hold customer data. Stream them to Horizon, or keep them on nodes and fetch only when an admin asks?
5. **coolify-rs.** My view: reference only, as the evaluation says. Its architecture is the one this design exists to avoid.
6. **Open source and enterprise.** The master plan's split was for a CA viewer. It needs redoing for a platform.
7. **The master plan.** It does not describe this product yet, and it wins over this repo. It needs an entry for the platform and a change to principle 4 ("exports never write back"), since the CA now fetches requests. That is your document to change.

## 12. Agreed on 18 Dec 2026, after the security discussion

Rohan, on the measures below: "okay i like all the ideas." The discussion compared this design with Coolify's model and with starwalk-ca's own standard (`docs/reference/core-security-model.md`). Each measure closes a gap that the comparison found.

1. **The node agent is a daemon, kept small.** Core's rule is "Nothing runs on nodes between renewals. No daemon." The platform needs a process on each server that connects out, because Horizon never connects in. So `starwalk-node` runs unprivileged, opens no listening port, and has a root half with fixed verbs. It gets size and dependency budgets checked in CI, like core's `tests/rust/budgets.sh`, with the numbers set when the contract is written. Every parser in it is fuzzed. The node documentation says plainly that this departs from core.
2. **An offline owner key signs policy bundles.** Policy, admin keys and limits no longer need root on every server by hand. A server accepts a new policy only when the owner key has signed it and its version is higher. Horizon can relay a bundle and cannot forge one. The owner key lives on a hardware key kept offline. Root on a server can still edit its own file, and the CLI says so.
3. **Servers sign their reports and receipts**, with sequence numbers. A taken Horizon cannot forge one server's report, hide a refusal, or replay an old status without a gap showing.
4. **Images carry build provenance** that the server verifies against the build identities its policy trusts, so a signer approves a digest whose origin has been checked.
5. **Stated limits, not measures.** A taken admin laptop can make the CLI show something false. Two signers shrink that without removing it. Public claims stay narrow: a taken Horizon cannot deploy or run commands on your servers. That is release 0.1.0. After revision 23 the claim is: it can run nothing that you have not allowed.

## 13. Access to Horizon: two layers

Rohan, 18 Dec 2026: "nothing is allowed until you have the cert then only you can finally login ... even if something gets hold of that cert, there is still the dashboard login screen." He chose "Access CA first" for who issues the first certificates. The first run follows his direction in 13.3, and the whole install is in section 14.

### 13.1 The two layers

1. **A device certificate.** Without one the TLS handshake fails. There is no page, no login screen and no error text, so a scanner learns nothing. A phishing site cannot relay the handshake either, because the client signs the handshake for the server it is really talking to.
2. **A login.** Username and password (argon2id, rate limited, checked against a list of common passwords), with one time codes as an option later. The session is bound to the certificate that opened it and is rechecked on every request.

A session lets a person view and click. Signing stays with hardware keys on the person's own computer, so neither layer can add anything to a server. A stolen certificate plus a stolen password can start, stop, restart, update and undo what is allowed there, and cannot deploy anything new.

### 13.2 The access CA

Made precise by contract C7 (`docs/contracts/access.md`), approved by Rohan on 18 Dec 2026 with batch C.

- A small key on the Horizon host, made at first run and sealed to the host, as core seals its passphrase with `systemd-creds`. Only a separate issuer process uses it, never the process that serves pages or parses input.
- It signs person certificates (client authentication) and the certificate of the people listener (server authentication). Its root is path length 0 and carries critical name constraints that permit Horizon's own address and nothing else, so a leaked key is not a way to make a trusted certificate for any other website. A constraint on the address alone is not enough, which was tested (C7 3.1).
- A person certificate lasts 365 days (approved 18 Dec 2026 with batch C). The first proposal was 90 days, renewed from inside Horizon after login. A browser cannot install a certificate by itself, so renewal is a fresh package, offered after login when 60 days are left.
- Nothing else trusts it. Node agents use certificates from the agent CA (14.4) on a separate listener, until they are moved to starwalk-ca. Neither kind of certificate works on the other listener.
- Revocation is a denylist that the web process checks after the handshake, plus a list of the serials Horizon issued: a certificate it never recorded is refused even if the CA signed it.
- When starwalk-ca is connected, an admin can move people to its certificates (core request 3). Until then, Rohan's answer of 18 Dec replaces the master plan's line "client certs from starwalk-ca" for people.

### 13.3 First run

Two directions from Rohan, 18 Dec 2026. First: "if a user is installing the dashborad, it is their resopnsibility to finish installing and setting it up right after. we are not liable for their loose actions. if they had to go somehwere. just shut the machine down dude". Second: "how about since the user would already be using the ssh tunneling would be better". So first run stays at one installer and one link, and the link is reached through an SSH tunnel. The whole journey, with what comes before and after, is section 14. What the setup program does:

1. The installer starts the setup program. It listens on loopback only, so there is nothing on the network to find, scan or claim. Browsers show no warning for `http://localhost`, so it needs no certificate and no https.
2. The installer prints a tunnel command and a link with the setup code, for example `ssh -L 7443:127.0.0.1:7443 you@10.0.0.5` and `http://localhost:7443/setup?code=7K2F9QXM`. On a machine with its own screen the link opens directly and no tunnel is needed.
3. The link opens a wizard in five steps: name the organisation, create the admin login, give the address Horizon will be reached at (prefilled), say where apps will run (14.5), and get the access package. The package holds a certificate, its key and the access CA root, with steps for the visitor's own system. The key is made on this server, held in memory and wiped once the download is done. That is a small departure from core's rule that keys are made where they are used, acceptable because a front door certificate alone opens nothing (13.1), and it was Rohan's proposal that the setup page hands the key over. Nothing is typed in the terminal, because the code rides inside the link.
4. The wizard then offers a test: open the real address and sign in with the new package. The page shows when a sign in has worked. The user presses Finish and the setup program closes for good. It does not wait for the test, so a package that does not work is only found by the user, and then only the recovery command in 13.6 can make a new one. The always on web process, which has no setup route in it, answers only to certificates. No restart is needed.
5. There is no timer. The setup program runs until setup is finished or the machine is stopped, which is the user's job. Running the installer again while setup is unfinished starts it again with a new code. After setup has finished, only the recovery command in 13.6 can issue a new package.

One safeguard stays, and it adds no step for the user. Rohan was asked which of three to keep and chose "Setup code in the link":

- **The setup code inside the link.** Behind the tunnel it guards against other local users on the same machine and against a port exposed by mistake.

The other two were cut by that answer: a real sign in before setup closes, and a window that closes by itself. Setup is also its own program, and the always on web process has no setup route in it. That is structure, not a safeguard he was asked about.

Horizon holds no authority, so a taken setup gives an attacker access to inventory and logs, not deploys. There is no fallback on the network in the first version: someone who cannot tunnel opens the link on the machine itself.

### 13.4 Other people

The admin chooses Add person and a role. Horizon makes a package (a certificate file with a passphrase) and a one time activation code. The package is shown once and not stored: if it is lost, the admin makes a new one. The admin sends the file and the codes by different routes. The person imports the package, opens Horizon, enters the activation code and sets their own password, so the admin never sees it. An invitation link, a time boxed endpoint that answers without a certificate while an invitation is open, is possible later and off by default.

### 13.5 Roles

Admin manages people, certificates and settings. Operator views everything, proposes and clicks. Viewer views. Auditor views the audit log and read only reports. Custom roles with project scopes come later (roadmap phase 6). A role limits Horizon. What a person may sign is the job of node policy.

### 13.6 Recovery

Lost certificate: the admin revokes it and issues a new package. Lost the only admin certificate: root on the Horizon host runs a recovery command that prints a new package. Forgotten password: an admin resets it, and the person chooses a new one with a new activation code. There is no reset by email, and the sign in page never offers recovery.

### 13.7 What an attacker gets

| If this happens | They get |
|---|---|
| Someone scans the internet and finds an unconfigured instance | Nothing: the setup page is on loopback, not on the network |
| Someone who leaves setup unfinished | Nothing from the network. On the machine itself, another local user needs the setup code. The setup program stays up until it is finished or the machine is stopped |
| An eavesdropper during setup | Scrambled traffic: the tunnel is SSH, and the user already checked the host key |
| An active man in the middle during setup | Nothing, unless they also beat the SSH host key check the user already does. Not deploys either way |
| A stolen certificate file | A passphrase protected file. Opened, it still faces the login |
| A stolen password | Nothing: the login cannot be reached without a certificate |
| A certificate and the password | View and click until the certificate is revoked. Nothing new on a node: signing needs a hardware key |
| A phishing site | Nothing: it cannot relay the certificate handshake, and the login is behind it |
| The Horizon host, root included | What section 9 says, plus the access CA key: it can mint certificates for Horizon's own front door and nothing else |
| A lost only certificate | A locked web UI. Recovery needs root on the host |
| Setup finished without the test, and the package does not work | A locked web UI. Recovery needs root on the host (13.6) |

## 14. Installing for a first time user

Rohan, 18 Dec 2026: "i believe most of the peole hwo try this out first will obvoiulsy tbe the self hoster. its not like we want to optimise completely for them but enough to know that is easy to them to setup without any problems". So the first user is one person with a laptop and one or two servers, and the bar is that nothing in the first ten minutes needs a document outside the wizard. Core already sets the pattern (`docs/install.md`, `docs/getting-started.md` and `docs/docker.md` in starwalk-ca), and this platform copies it where it fits, so the two tools feel like one. This section is a proposal, apart from the points marked agreed.

### 14.1 The journey

| Step | Where | The user | What happens |
|---|---|---|---|
| 1 | The server | Runs the installer, one command | It checks the download, the system and the clock, installs software only, starts the setup program on loopback and prints the tunnel command and the link |
| 2 | Their computer | Pastes the tunnel command, opens the link | The wizard opens. Nothing is on the network |
| 3 | The browser | Finishes the wizard, five short steps | An organisation, an admin login, Horizon's address, where apps will run, an access package |
| 4 | The browser | Imports the package, tests it with a sign in, presses Finish | The wizard shows the steps for the visitor's system, shows when a sign in has worked, and closes setup when the user presses Finish |
| 5 | Their computer | Installs `sw` and registers a security key | The key is what approves a deploy |
| 6 | Horizon | Deploys the sample app and approves it in the terminal with a touch | A container runs, by digest, on the first node |

Target: a fresh server to a running sample app in about ten minutes. A test runs steps 1 to 4 on a clean machine in CI, so the target cannot quietly rot.

The screens for this journey are in `docs/mockup/design`: Install, Setup1 to Setup6, FirstRun, SignIn, People, AddPerson and AddServer.

### 14.2 The installer

- One command, as core's `get.sh`: download it, read it if you like, run it. It checks the download against the release's `SHA256SUMS`, and the signature when `cosign` is installed. It installs software only, never creates an instance, is safe to run again, and prints numbered steps in core's output style (`docs/output.md`).
- Before it changes anything it checks the system and says plainly what is wrong: distribution and architecture, systemd, a clock that is in sync (certificates fail on a wrong clock), free ports, a running firewall (it prints the one rule to add and changes nothing itself) and disk space. Where `systemd-creds` is missing it falls back to a 0600 file and says so, as core does.
- The tunnel line uses the address the installer can see. On cloud servers that may be a private address, so the line says to use the address the user logs in with.
- The same lifecycle as core: `doctor`, `upgrade` with `--rollback` and a snapshot first, `uninstall --dry-run`, `backup` and `restore --verify-only`.
- `.deb` and `.rpm` packages and the release layout follow core's. Releases are signed in CI with Sigstore, keyless, as core does (agreed, Rohan, 18 Dec 2026: "Same as core: Sigstore (Recommended)"), so one tool, `cosign`, checks both projects. The CI rule in `CLAUDE.md` was widened to allow it: no deploys and no long lived secrets.

### 14.3 One command from the user's computer

`sw setup you@server` does steps 1 and 2: it connects with the user's own SSH, runs the same installer, opens the tunnel and opens the link. It is a convenience over the same installer, not a second way to install. It shows what it runs, uses the user's own SSH access and never Horizon's, and it is built once `sw` exists, which it must anyway for signing.

### 14.4 No CA needed to start (agreed)

The CA is a feature of the platform, not a prerequisite (Rohan, 18 Dec: "a feature apart from the normal stuff that coolify does"). So a first install has no CA host. Until agents are moved to one, Horizon issues node certificates itself, from an agent CA kept like the access CA: sealed to the host, used only by the issuer process, client authentication only, trusted only on the agent listener. A taken Horizon host could mint node certificates, and it gains nothing against nodes by doing so: they act only on signed intents and receive secrets sealed to their own keys. Pairing a CA (C11) does not change this. Moving node certificates to starwalk-ca is a later step, by choice, and it also stops a taken Horizon from minting them. Single machine mode (14.5) makes this needed: with no CA host there is no other source of node certificates. A Unix socket for the local agent would avoid it for the first node but adds a second transport, so my view is one mTLS path. Agreed, Rohan, 18 Dec 2026: asked who issues node certificates until a CA is connected, he chose "The dashboard, agent CA (Recommended)".

### 14.5 One machine or two (agreed)

The wizard asks "Where will your apps run?" with two answers.

- **This machine.** Horizon and the node agent share the server. It is for trying it out and for small setups, as core says of Docker: "Docker is for trying it out." The two run as different system users under systemd sandboxing, the node's policy is root owned, and the agent connects to Horizon like any node. The claim is narrower and said plainly on the screen, in the wizard and in the README: a taken Horizon process cannot make this machine run commands of its own choosing, except through a local privilege escalation on the same machine.
- **Another server.** The wizard shows one command to run on the user's own computer, `sw node add you@other-server`. It uses the user's own SSH access, installs the agent, writes the node's first policy with the user's signing key and enrols the node. Horizon never connects to the node and holds no key that does. The full claim is made for this setup.

Agreed, Rohan, 18 Dec 2026: asked "Should a first install work on one machine?", he answered "Yes, one machine". The proposal he answered included the narrower claim, said plainly.

### 14.6 The security key (agreed)

Deploying needs a FIDO2 security key and its touch. Setup works without one, and the wizard says so on its first step, with what to buy, so nobody finds out at step 6. A first time user may try the platform with a software key. It is switched on only by root on the node, off by default, and every approval made with one is labelled "software key, no touch". Horizon is still unable to deploy. What is given up is the protection against a stolen or infected laptop. It bends "hardware key, with a touch", which is why it is a node policy switch and not a default. Agreed, Rohan, 18 Dec 2026: asked whether a first time user may try the platform with a software key, he chose "Yes, off by default (Recommended)".

### 14.7 Looking around without a server

A container on the user's own computer with sample data, listening on loopback only, with made up names, no enrolment and no real keys. Like core's Docker page, it is for looking and says so on every screen. It lets contributors and the curious see the product in a minute.

### 14.8 Not part of the first install

Domains and public certificates for apps (phase 3), builds (phase 5), people and roles beyond the admin (phase 6) and the CA host with its features (phase 2). The first app is a sample app pinned by digest in the release, so a first deploy needs no domain and no registry account.

### 14.9 What an attacker gets

| If this happens | They get |
|---|---|
| A damaged or swapped release file | Caught by the checksums, and by the signature where `cosign` is installed. Someone who changes both the download and the checks gets root on the server, as with any installer. Reading the script first is advised, as in core |
| A fake download address | The same: the installer is only as trustworthy as the address it came from. The README gives one address |
| A network attacker during install | Nothing: the release is checked, and setup is on loopback behind the SSH tunnel, never on the network |
| Another user on the same server during setup | Nothing without the setup code |
| Someone who leaves setup unfinished | Nothing from the network. Another local user still needs the setup code. The setup program stays up until it is finished or the machine is stopped |
| Setup finished without the test, and the package does not work | A locked web UI until root on the host makes a new package (13.6) |
| Single machine mode, Horizon process taken | A chance to attack the node through the operating system of the same machine. In the two machine setup, nothing on the node |
| Single machine mode, root on the machine | Everything on it, because Horizon and the node are the same machine. The claim for this setup says so |
| A software key, on a node that allows it | A stolen or infected laptop can sign for that node. Horizon still cannot |
| A taken Horizon host that minted node certificates (14.4) | Nothing more against nodes than a taken Horizon has (section 9): they act on approvals, and on clicks inside them |

## 15. What is not Rust

Everything we write is Rust: the product, the tests, the checks and the generators (Rohan, 19 Dec 2026). This section lists what is not, so that nothing is hidden. Rohan agreed the first three exceptions in 15.1 on 19 Dec 2026: asked "Are the three exceptions fine?", he answered "Approve all three". He agreed the fourth on 22 Dec 2026: asked "Should I add the exception, or rework it?", he answered "Add the exception". He agreed the fifth on 28 Dec 2026, after the trial `docs/spikes/T3-window.md`: asked "Which window should StarWalk use?", he answered "Web view".

### 15.1 The five exceptions

| What | Where it is used | Why it is not Rust | What keeps it small |
|---|---|---|---|
| The installer stubs `get.sh` and `node-install.sh` | The first command on a new machine | A bare machine has nothing else to start with, and one link is how people install | A few lines of POSIX shell that download the Rust installer, check it and start it. `get.sh sw` also puts `sw` on a person's computer, with the same checks (Rohan, 23 Dec 2026, contracts revision 21). All the logic is Rust. The script is short enough to read before it is run (14.2) |
| SQLite | Horizon's two databases, in the web and parse programs only | The stores written in Rust are years younger, and a damaged record of what is deployed costs more than a rare bug in a C library that needs SQL or a database file we never take from outside | Defensive mode, no trusted schema, no symlinks, bound parameters only, one storage module. The web process opens the database that the parse process writes read only |
| HTML and CSS in the browser | The web UI (section 8) | A browser runs HTML and CSS. JavaScript and WebAssembly would add a second language and a larger attack surface | Pages are rendered on the server, with a strict content security policy, no script and no WebAssembly |
| The commands `sw` sends over SSH | `sw node add`, on the server it adds | SSH hands a command to the server's shell, and a new server has none of our programs yet | A few short POSIX shell commands that look at the server, copy files, check their SHA-256, start the installer stub and the node helper, and tidy up. The choices are made in Rust. A value put into a command is checked or quoted. Root checks a sent file before it uses it |
| HTML and CSS in StarWalk's window | The window on a person's computer, which shows what they approve (C8 4.1) | The window uses the web view that the system already has. The other way, a library that draws everything itself, brings more outside code, and its part for screen readers broke our rules on Linux when we tried it | Script is switched off. The window loads its own pages only and nothing from the network. It holds no key |

### 15.2 Not ours, and agreed before

| What | Why |
|---|---|
| The system's web view: WebKit on a Mac, WebKitGTK on Linux | It draws StarWalk's window. The system keeps it up to date. We use it through `wry` and `tao`, which are Rust |
| AWS-LC, the C library under `aws-lc-rs` | The one crypto library, as in core |
| OpenSSH on the admin's machine | `sw` signs by running `ssh-keygen`, which supports hardware keys. Our own verifier is Rust, and it is checked against OpenSSH |
| systemd, Podman, the kernel's packet filter (`nftables`) and `mount` on the node | The node drives them with fixed verbs and root owned templates. We do not rebuild them |
| The server's own Docker, where it is installed | The node sends it a few fixed requests and no others (C10 5.2). We never install it |
| Apps | They run in containers and can be written in any language |
| `cargo-deny`, `cargo-audit`, `cosign` and the GitHub workflow files | Tools and configuration of the build, not code in the product |

Not decided yet: the edge proxy of phase 3 (domains and certificates for apps). It gets its own plan, and it is added to 15.1 if it is not Rust.

### 15.3 What an attacker gets

| If this happens | They get |
|---|---|
| A memory bug in SQLite is used against the web or the parse process | Code in that one process: no CA key, no node key and no way to run anything on a node. It sees Horizon's own data, which holds ciphertext of secrets. SQL never comes from outside and a database file is never taken from outside, so the bug has little to reach |
| A memory bug in AWS-LC | The same as in core. The signature checks are tested against OpenSSH and fuzzed |
| A mistake in an installer stub | A wrong install on the machine being installed, at install time. A swapped download is covered in 14.9 |
| A mistake in a command `sw` sends | The wrong thing run as root on the server being added. The command runs on no other machine |
| A fault in the web view behind StarWalk's window | They have to bring it into the window first, which loads nothing from outside and runs no script. Then: code on the computer of the person who approves. It can read what is typed into the window, and show one thing while another is sent to be signed. It finds no key, and it gets one signature for each touch |
| Script in the browser | There is none. Text from a node cannot become a script, because no script runs |
