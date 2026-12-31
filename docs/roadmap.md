# Roadmap

Proposal by the dashboard agent, 18 Dec 2026. Order, not dates (Rohan, 17 Dec: the plan's dates do not bind). Each phase gets its own build plan for Rohan's approval before any code. The design is `docs/design.md`.

## The releases

Agreed with Rohan on 31 Dec 2026. Asked "Is this the plan you want written down?", he answered "Yes, write it".

**0.2.0, easy to run your apps.** The plan is `docs/plan-0.2.0.md`. The daily buttons and adding an app by its name are built and in the alpha.

| Step | What you get |
|---|---|
| 1. See your Docker | Containers that you already have, in the same list, with start, stop, restart and logs |
| 2. Compose files and data | Paste a compose file and it runs. Databases, stored data, backups, passwords, and a button that opens an app in the home network |
| 3. Move from Docker | One approval for each app, with a way back for a week. `docker ps` shows StarWalk's apps too |
| 4. Special access | Graphics cards, VPNs, USB devices |
| 5. A new setup | One command that also adds what is missing, a one-time code, then approving with face, finger, PIN or a security key. Windows, Mac and Linux |
| 6. The real test | A newcomer sets it up without help. Then Rohan's own servers, without downtime. Then the release |

**0.3.0, a fleet with domains.** Each step gets a design that Rohan approves before any code. Only the last one has its plan, `docs/plan-0.3.0.md`.

| Step | What you get |
|---|---|
| 7. Domains | Type a domain. HTTPS is set up and renewed |
| 8. Edges and the network map | As many edges as you want, each domain on one of them, and a map of what goes where |
| 9. Notifications | A certificate that does not renew, a server or an app that is down, a failed update or backup, a full disk. Sent where you choose, for example by email, Telegram, Discord, Slack, ntfy or a webhook |
| 10. StarWalk CA | Pair from the CA's own command line, and see on both sides that it worked |

**Later:** two edges that serve the same domains, where one takes over when the other fails. The design of step 8 leaves room for it.

## The phases

This is the first order, from 18 Dec 2026. Where it differs from the releases above, the releases hold.

The order follows one rule: **the security spine first, features on top of it.** Nothing that changes a node is built before signed intents and node policy work end to end.

| Phase | What | Done when |
|---|---|---|
| 0 | **Contracts.** Written formats with a version field each: the intent, the node policy file, the agent protocol, the agent report, the signed server report, the owner signed policy bundle, the access package, the proposal API, and the release and install layout. Each is a contract document in core's style in `docs/contracts/`, with an attacker table | Rohan approves the contracts in three batches (`docs/phase0-plan.md`) |
| 1 | **The spine.** Horizon server with the two layer front door (access CA, certificate then login, a one shot first run setup program, no script UI), the installer and first run wizard (design section 14), the platform agent and its root helper (its certificate from Horizon's own agent CA), the `sw` CLI signing intents with a hardware key (or a software key where a node allows it), node policy checks, replay protection. One verb end to end: `deploy` of a container by digest on one node, with health check and rollback. Plus read verbs: status, inventory, bounded logs | A deploy signed on a YubiKey runs on a lab node, and every forged, replayed, expired, out of scope or unsigned intent is refused, each with a test. A new user with one fresh server reaches the sample app by following only the wizard, in single machine mode and in the two machine setup |
| 2a | **Seeing the CA.** A CA pairs with Horizon and sends its signed snapshots, and the page StarWalk CA shows them: certificates, nodes, routes, what ends soon, and the CA's own checks. The contract is C11 (`docs/contracts/ca-link.md`), approved by Rohan on 26 Dec 2026. It is step 10, after domains, edges and notifications | A CA is paired on a test machine, and every row of C11's sections 5, 7, 8 and 9 has a test |
| 2b | **Asking the CA.** An admin allows an app to have a certificate from the CA, with a touch. The CA fetches the request, and the server renews by itself. The contract is C12 (`docs/contracts/ca-requests.md`), approved by Rohan on 27 Dec 2026. Agent certificates from the CA, and people's certificates from it, come later and need a contract of their own | Every row of C12's sections 3 to 8 has a test, and the cases in `docs/plan-0.3.0.md` pass against a real CA. Waits for the CA's side |
| 3 | **Domains and the edge.** An edge node proxy managed by signed intents, ACME on the edge node itself, internal mTLS to apps. Several edges, each with its own domains. It comes before phase 2 now | Public site served, private keys never off the edge node |
| 4 | **Secrets and databases.** Secrets encrypted to node keys, managed PostgreSQL with TLS from the CA, encrypted backups to an offline key, scheduled tasks | Restore test passes from an encrypted backup |
| 5 | **Builds.** A separate build host, signed images, auto deploy to non production by node policy | A git push reaches staging with no human, and cannot reach production without one |
| 6 | **Teams.** Scopes, two person approval, metrics. Notifications are step 9 now. Where the open source and enterprise line falls is Rohan's call | |
| 7 | **The service catalogue.** A checked subset of compose files, translated to our own units | |

Phase 0 has its own build plan, `docs/phase0-plan.md`, approved by Rohan on 18 Dec 2026. It added two contracts and moved the CA snapshot and request to phase 2. Phase 0 is done: batches A, B and C were all approved on 18 Dec 2026. Phase 1 needs its own build plan, approved by Rohan, before any code. It is in `docs/phase1-plan.md` and Rohan approved it on 18 Dec 2026.

Phases 2a and 2b are the last step of release 0.3.0. Rohan approved their build plan, `docs/plan-0.3.0.md`, on 27 Dec 2026. On 31 Dec 2026 he put domains before them: asked "Should domains with automatic HTTPS come before connecting StarWalk CA?", he answered "Domains first".

Not on the roadmap, by design: a browser terminal, free form commands, the Docker socket, building on production nodes, root SSH from Horizon.
