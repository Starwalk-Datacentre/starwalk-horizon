# Contributing

Thank you for looking. The most useful things right now are reports: where setup lost you, what broke, and which security key you used. [Open an issue](https://github.com/Starwalk-Datacentre/starwalk-horizon/issues) for any of them.

Found a way around the security? Do not open an issue. [SECURITY.md](SECURITY.md) says how to report it privately.

## A change to the code

1. Open an issue first, so that nobody does the work twice.
2. Install Rust with [rustup](https://rustup.rs). The repository pins the version.
3. Make the change, with a test that fails without it.
4. Run the checks that CI runs:

   ```sh
   cargo xtask ci
   ```

   `cargo xtask ci --fast` leaves out the release build and the advisory check. It needs `cargo-deny`, and the full run needs `cargo-audit`.

## Rules that surprise people

- **Everything is Rust,** also the tests and the tools. The few exceptions are in section 15 of the [design](docs/design.md).
- **No `unsafe`, and no `unwrap`, `expect` or `panic` outside tests.**
- **A new dependency needs a written reason.** Every crate ends up in a program that holds a key or runs as root.
- **A format changes in its [contract](docs/contracts/README.md) first,** and in the code after that.
- **A change that a user can see changes the [guide](docs/guide/README.md) in the same commit.** `cargo xtask guide` fails when a command, a setting, a server rule or a refusal reason has no entry.
- **Text is plain:** short sentences, no slogans, and no dash as punctuation. Say what does not work as clearly as what does.

## What to read

1. [CLAUDE.md](CLAUDE.md): the rules of this repository.
2. [The security bar](docs/reference/core-security-model.md), as StarWalk CA sets it.
3. [Design](docs/design.md): the architecture and the security model.
4. [Contracts](docs/contracts/README.md): every format and protocol.
5. [Roadmap](docs/roadmap.md): the order of work, and [the plan of the work in progress](docs/phase1-plan.md).

Further back: [the plan for the contracts](docs/phase0-plan.md), [what Horizon needs from StarWalk CA](docs/core-contract.md), [the look of the pages](docs/ui-direction.md) with [its boards](docs/mockup/), [what we learned from Coolify's design](docs/reference/coolify-rs-evaluation.md) and [earlier plans](docs/archive/).

## Where things are

| Path | What it holds |
|---|---|
| `crates/` | The libraries and programs, and `sw-ref`, the second reader of the contracts |
| `packaging/` | The installers, the systemd units and the templates |
| `xtask/` | The checks: `cargo xtask ci` runs them all, and `cargo xtask fuzz` runs every fuzz target. That one needs the pinned nightly and `cargo-fuzz` |
| `fuzz/` | One fuzz target for each fuzz name in the contracts |
| `tests/` | The test vectors, and the table of the tests that the contracts name |
| `docs/guide/` | The guide for people who use Horizon |
| `docs/` | Design, contracts, plans and reference |
