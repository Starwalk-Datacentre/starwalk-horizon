# StarWalk Horizon

StarWalk Horizon is a management platform for servers you run yourself: applications, databases, services, domains, TLS, deploys, logs and backups, with StarWalk CA built in. Written in Rust.

It is built so that taking over the platform does not give you the servers. The platform can show and propose. Changes that run code on a server are approved by a person with a hardware key and checked by the server itself before anything happens. Every connection uses mutual TLS from your own StarWalk CA.

Status: in development. There is no release and nothing to install. The libraries that read the platform's documents and make a node's decisions are being built and tested. The plan for the work in progress is `docs/phase1-plan.md`.

## How it fits together

```
 admin (browser: view, propose)  ──mTLS──▶  Horizon host    ◀──mTLS──  platform agent on each node
 admin (sw CLI + hardware key: approve) ─▶   (no keys, no      ◀──SSH──  CA host connects out:
                                              authority)                 pushes snapshot, fetches requests
```

- Horizon never connects to a node or the CA. They connect to it.
- A node acts only on intents signed by people its own policy trusts.
- The CA never listens and only does CA work.

## Read in this order

1. `CLAUDE.md`: rules.
2. `docs/reference/core-security-model.md`: the bar, as starwalk-ca sets it.
3. `docs/design.md`: the platform's architecture and security model.
4. `docs/roadmap.md`: the order of work.
5. `docs/phase0-plan.md`: the build plan for the contracts, approved. The contracts themselves are in `docs/contracts/`.
6. `docs/contracts/README.md`: the contracts, with their status. All three batches are approved and frozen, so phase 0 is done.
7. `docs/phase1-plan.md`: the build plan for phase 1, the spine. Approved.
8. `docs/core-contract.md`: what the platform needs from starwalk-ca.
9. `docs/ui-direction.md` and `docs/mockup/` (open `design/Main.dc.html`): the look of the web UI.
10. `docs/reference/coolify-rs-evaluation.md`: what Coolify's design does, and what not to copy.
11. `docs/archive/`: the earlier viewer only plans, kept for history.

## Layout

| Path | Purpose |
|---|---|
| `crates/` | The Rust workspace: the libraries and programs, and `sw-ref`, the second reader of the contracts |
| `xtask/` | The checks of this repository, in Rust: `cargo xtask ci` runs what CI runs, and `cargo xtask fuzz` runs every fuzz target (it needs the pinned nightly and `cargo-fuzz`) |
| `fuzz/` | One fuzz target for each fuzz name in the contracts |
| `tests/` | The test vectors and the table of the tests that the contracts name |
| `docs/` | Design, contracts, reference |
| `CLAUDE.md` | Rules for working in this repo |
| `LICENSE`, `NOTICE` | Apache License 2.0 |
| `SECURITY.md` | How to report a security problem |

## Security

StarWalk Horizon has no release yet. The design, the contracts, the plans and the code are public so that people can review them before a release. Report a security problem privately, to [security@starwalk.tech](mailto:security@starwalk.tech) or through this repository's Security tab. [SECURITY.md](SECURITY.md) has the details.

## License

StarWalk Horizon is made by [StarWalk Datacentre](https://starwalk.tech) and released under the [Apache License 2.0](LICENSE).
