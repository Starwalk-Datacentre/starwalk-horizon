# Roadmap

Proposal by the dashboard agent, 18 Dec 2026. Order, not dates (Rohan, 17 Dec: the plan's dates do not bind). Each phase gets its own build plan for Rohan's approval before any code. The design is `docs/design.md`.

The order follows one rule: **the security spine first, features on top of it.** Nothing that changes a node is built before signed intents and node policy work end to end.

| Phase | What | Done when |
|---|---|---|
| 0 | **Contracts.** Written formats with a version field each: the intent, the node policy file, the agent protocol, the agent report, the signed server report, the owner signed policy bundle, the access package, the proposal API, and the release and install layout. Each is a contract document in core's style in `docs/contracts/`, with an attacker table | Rohan approves the contracts in three batches (`docs/phase0-plan.md`) |
| 1 | **The spine.** Horizon server with the two layer front door (access CA, certificate then login, a one shot first run setup program, no script UI), the installer and first run wizard (design section 14), the platform agent and its root helper (its certificate from Horizon's own agent CA), the `sw` CLI signing intents with a hardware key (or a software key where a node allows it), node policy checks, replay protection. One verb end to end: `deploy` of a container by digest on one node, with health check and rollback. Plus read verbs: status, inventory, bounded logs | A deploy signed on a YubiKey runs on a lab node, and every forged, replayed, expired, out of scope or unsigned intent is refused, each with a test. A new user with one fresh server reaches the sample app by following only the wizard, in single machine mode and in the two machine setup |
| 2a | **Seeing the CA.** A CA pairs with Horizon and sends its signed snapshots, and the page StarWalk CA shows them: certificates, nodes, routes, what ends soon, and the CA's own checks. The contract is C11 (`docs/contracts/ca-link.md`), approved by Rohan on 26 Dec 2026. Building starts after release 0.2.0 | A CA is paired on a test machine, and every row of C11's sections 5, 7, 8 and 9 has a test |
| 2b | **Asking the CA.** An admin allows an app to have a certificate from the CA, with a touch. The CA fetches the request, and the server renews by itself. The contract is C12 (`docs/contracts/ca-requests.md`), approved by Rohan on 27 Dec 2026. Agent certificates from the CA, and people's certificates from it, come later and need a contract of their own | Every row of C12's sections 3 to 8 has a test, and the cases in `docs/plan-0.3.0.md` pass against a real CA. Waits for the CA's side |
| 3 | **Domains and the edge.** An edge node proxy managed by signed intents, ACME on the edge node itself, internal mTLS to apps | Public site served, private keys never off the edge node |
| 4 | **Secrets and databases.** Secrets encrypted to node keys, managed PostgreSQL with TLS from the CA, encrypted backups to an offline key, scheduled tasks | Restore test passes from an encrypted backup |
| 5 | **Builds.** A separate build host, signed images, auto deploy to non production by node policy | A git push reaches staging with no human, and cannot reach production without one |
| 6 | **Teams.** Scopes, two person approval, notifications, metrics. Where the open source and enterprise line falls is Rohan's call | |
| 7 | **The service catalogue.** A checked subset of compose files, translated to our own units | |

Phase 0 has its own build plan, `docs/phase0-plan.md`, approved by Rohan on 18 Dec 2026. It added two contracts and moved the CA snapshot and request to phase 2. Phase 0 is done: batches A, B and C were all approved on 18 Dec 2026. Phase 1 needs its own build plan, approved by Rohan, before any code. It is in `docs/phase1-plan.md` and Rohan approved it on 18 Dec 2026.

Phases 2a and 2b are release 0.3.0. Rohan approved its build plan, `docs/plan-0.3.0.md`, on 27 Dec 2026. Its code waits for release 0.2.0.

Not on the roadmap, by design: a browser terminal, free form commands, the Docker socket, building on production nodes, root SSH from Horizon.
