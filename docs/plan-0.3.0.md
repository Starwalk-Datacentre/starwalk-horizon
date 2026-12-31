# Build plan for 0.3.0: StarWalk CA, connected

Status: **approved by Rohan, 27 Dec 2026. Nothing is built.** Asked for with: "lets plan the full CA connection + full test integration as well for it in 0.3.0 please". Asked "Do you approve the 0.3.0 plan, with work on the C12 text starting now?", he answered "Approve the plan". That covers the four views of section 6. The contract C12 and the changes to C11 were approved on the same day, as contracts revision 31. Code waits for 0.2.0.

**Changed on 31 Dec 2026.** This is now the plan for the last step of 0.3.0. Domains, several edges and notifications come before it, each with a design of its own (`docs/roadmap.md`). Asked "Should domains with automatic HTTPS come before connecting StarWalk CA?", Rohan answered "Domains first". The parts and the tests below stay as approved.

Section numbers such as "C11 8" point into `docs/contracts/`. "Core" is the StarWalk CA project.

## 1. What this delivers

1. You pair a CA with Horizon once: a command on each side, one fingerprint to compare.
2. Horizon shows the CA: its certificates, what ends soon, its machines and its own checks.
3. You allow an app to have a certificate from the CA, with one touch on your computer. The server fetches it and renews it by itself. The CA needs no access to that server.
4. If you choose it, servers connect to Horizon with certificates from the CA too.
5. All of it is tested against the real CA, on real machines, before every release.

The rules stay: the CA never listens, and starts every connection. Horizon cannot make the CA sign anything. A separate machine holds the CA.

**Not in this plan:** public domains and the edge proxy, which come first and have a design of their own, people's sign-in certificates from the CA, more than one CA for a Horizon, and two person approval for requests to the CA.

## 2. Where we stand

| Piece | State |
|---|---|
| Contract C11, how the CA hands over its state | Approved, with revisions 28 and 31 |
| The CA's side of that | Released in StarWalk CA 2.5.0. We have read it against C11 and not run it |
| Horizon's side of that | Not started |
| Contract C12, asking the CA for certificates | Approved, revision 31. No code on either side |
| A stand-in CA that makes 18 faults on purpose, and 9 folders of samples | Here, from core |

So parts 1 and 2 wait only for 0.2.0 and for the steps of 0.3.0 that come first. **Parts 3 and 4 also wait for core.** Part 4 also needs a revision of C12, which does not cover it yet.

## 3. The parts

Each part ends with something you press yourself. The next one starts when you say that it is right.

| Part | You can press | Size | Waits for |
|---|---|---|---|
| **0. Contracts and trials** | Nothing. Both texts are approved, and the trials are open | M | 0.2.0 |
| **1. Pair** | `swh ca pair` here, `ca link add` there, compare, `yes` | L | Part 0 |
| **2. See** | The page StarWalk CA | L | Part 1 |
| **3. Certificates for apps** | Allow a certificate for an app, and see it renew | XL, in two halves | Core steps 4 to 6 |
| **4. Servers on the CA** | Move one server over, and back | M | Core step 7 |
| **5. The release** | The update from 0.2.0, the full test, the guide | M | All |

### Part 0. Contracts and trials

- **C11, a small revision.** `late` ends only with a snapshot that is not out of date itself. Without `next_due`, the two hours count from the earlier of `made_at` and the arrival. Trying the link on the side of the CA showed both gaps. Approved.
- **C12, asking the CA.** New, written together with core: the request, the certificate request, the result, the refusal codes and the limits. Approved. C1, C2 and C7 have its changes in full. The exact messages, keys, calls, paths and units in C5, C6, C8, C9 and C10 are a revision of their own, before part 3 is built.
- **Trials:** Horizon's TLS with raw public keys against the real CA 2.5.0. A certificate file changed under a running app: which well known apps read it again by themselves, and which need a restart.

### Part 1. Pair

- The link program `starwalk-horizon-link`: its own user, one port, open only while a CA is paired or being paired. It stores bytes and reads no JSON.
- `swh ca pair`, `status` and `remove`, the checks in `swh doctor`, backup and restore, uninstall.
- Two rules from reading core's code. Trouble of Horizon's own is always answered 503, because 400, 404 and 422 stop the CA until a person acts. A CA that was removed knocks every 5 minutes, so it must never block a new one that is being paired.

### Part 2. See

- The parse program reads snapshots: all checks of C11 8, the notes and the stops of C11 9.
- The page StarWalk CA, for Admins and Auditors, with its place in the menu. The overview shows a stop in red. Activity has one entry when it begins.
- One new library, `serde_json`, in the parse program only (C11 16).

**After this part we stop and look.** It could be released by itself.

### Part 3. Certificates for apps

**3a, asking.** `sw` shows in full what the CA is asked for. One touch covers the app and its certificate. The CA fetches the request, checks your key against its own list, and answers with a signed result.

**3b, using.** The server makes the key, and the key never leaves it. Its root half signs the certificate request with the server's own identity, so a taken Horizon cannot ask with a key of its own. The certificate travels through Horizon. Before it is installed, the server checks that it fits its key, the root pinned on that server, the approved names and the dates. The app gets the files in a folder. A new certificate comes at half time, and the old one stays until the new one is in place.

Proposed by core: 10 days, renewed with 5 left. Removing the app ends the renewal.

### Part 4. Servers on the CA

The listener accepts both CAs and notes for each server which one it expects. A server is moved one at a time, and the old certificate is put aside only after the new one has connected. Horizon's own agent CA stays as the way back.

This is a choice and never the default. It gives one record of all certificates. It also makes the way to every server depend on the CA, so a CA that is away for too long would lock servers out.

### Part 5. The release

The update from 0.2.0 with a running fleet, the way back, new pages in the guide, and the full test of section 4 on the release files.

## 4. The full test

Four layers. The first two run on every change, the last two before a release.

| Layer | What | When |
|---|---|---|
| **1. Rules** | Every row of C11 5, 7, 8 and 9, and of C12, is a named test. Core's samples as they are, and with one thing changed. Both readers, ours and the second one, agree. Fuzzing of everything that comes from the CA | Every change. Long fuzz runs before a release |
| **2. Stand-in CA** | Our real programs against core's stand-in with its 18 faults | Every change |
| **3. The real CA** | One command builds the lab, runs the cases below and writes a report | Each part, and before a release |
| **4. You** | The guide followed word for word, by a person, on fresh machines | Before a release |

The runner of layer 3 is written in Rust, as `cargo xtask ca-lab`. It uses a published CA release, checked by its signature. Whether it can also run on GitHub is a trial: it needs systemd in several machines.

**The lab**

| Machine | Role |
|---|---|
| `ca-1`, `ca-2` | The real StarWalk CA, primary and standby. Made for the test and thrown away |
| `hz` | Horizon |
| `app-1` to `app-5` | Servers: Debian 13, Debian 12, Ubuntu 24.04, Rocky 9, Arch |
| `pc` | The admin's computer with `sw` |
| `evil` | A Horizon that lies, and a network that cuts, delays and repeats |

Most of it can run as containers. Two things need real virtual machines: tests that move the clock, because containers share one, and sudden loss of power. No CA and no Horizon that somebody uses is ever part of it.

**The cases against the real CA**

| Group | Cases |
|---|---|
| Pairing | The good way with `own` and with `all`. A wrong, used and expired string. Root waits, and 409 becomes 204. Root answers no. `ca link rm` and pair again. Another CA. An old CA that knocks during a pairing |
| Seeing | A new, a revoked and an ended certificate reach the page. An intermediate that ends. A CA whose root signs directly. A picture in many parts, at the limits of C11 11 |
| Trouble | Horizon off for more than an hour, and `late` ends by itself. The CA off. A 204 that is lost. A full disk on each side. A stop of the machine between every two steps. Clocks that differ |
| The CA changes | Failover to `ca-2` and back. Restore from a backup. A new ledger. A CA that goes back to 2.4 and forward again |
| Horizon changes | Backup and restore, update and way back, uninstall with and without data. An unknown snapshot format, and then a newer Horizon that reads it |
| Certificates | Issue, renew, remove, revoke. Several apps on several servers. Two apps that talk to each other with mTLS, and one without a certificate that is refused. Horizon away for five days |
| Servers on the CA | Move one, move all, move back. An expired certificate. A CA that is away while one is due |
| A liar in the middle | A key of its own for an approved name. An old request. A request for another CA. A held message. A flood. A wrong root. Each is refused, with the code that the contract names |
| Keys | A real security key of both types, for the requests |

**0.3.0 is done when**

1. A new person pairs a CA by following only the guide.
2. Every case above passes on the release files, and the report is kept.
3. The lying Horizon gets no certificate, no key and no name that nobody approved.
4. Apps kept running, and certificates renewed, for 14 days in the lab without a hand on it. That is longer than one certificate lives.
5. Every fuzz target ran for 4 hours without a crash.
6. A server update from 0.2.0 stops no app.

## 5. What core has to build

| Core's step | What | Needed for |
|---|---|---|
| 4 | Signing separated from delivery over SSH | Part 3 |
| 5 | The list of admins on the CA, requests, results | Part 3a |
| 6 | Certificates for servers without SSH access | Part 3b |
| 7 | A separate client CA with its own revocation list | Part 4 |

The order of these steps is set in the CA project.

## 6. What Rohan decides

| | Question | My view |
|---|---|---|
| 1 | Does 0.3.0 wait for everything, or does seeing come first? | **Everything, as you asked,** with a stop after part 2. If core's steps are not out when part 2 is right, release parts 1 and 2 as 0.3.0 and the rest as 0.4.0. Seeing is useful by itself and should not wait for a long time |
| 2 | Are servers on the CA (part 4) in 0.3.0? | Yes, but last, and the first to be left out. It gains the least |
| 3 | May the text of C12 be written now, while 0.2.0 is being built? | Yes. It is only text, and core cannot start step 5 without it. Done |
| 4 | Do domains come after this? | My view was yes, because the edge needs certificates for the way from the proxy to the app, and part 3 gives them. **Rohan decided on 31 Dec 2026: domains first.** So the design of domains has to say how the way from an edge to an app on another server is protected without a CA |

## 7. What an attacker gets

For parts 1 and 2 the table of C11 15 holds. For part 3 the table of C12 13 holds. In short:

| Who has | Gets | Does not get |
|---|---|---|
| The Horizon host | Can hold back requests and certificates, until they run out | A certificate, a private key, or a new permission |
| One server | Certificates for the names that were allowed to that server | Names of other servers |
| An admin's security key | What the list on the CA allows that admin | The root key, trust, or the list of admins |
| The CA host | Everything the CA can sign, as today | A command on a server. What it signs is checked there against the approved names |
| The lab | Test keys that are thrown away | Anything of a real CA |
