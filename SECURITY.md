# Security policy

## Reporting a vulnerability

Please report security problems **privately**, never in a public issue, discussion or pull request. Either route reaches the maintainers:

- **GitHub:** "Report a vulnerability" under this repository's *Security* tab (private vulnerability reporting).
- **Email:** [security@starwalk.tech](mailto:security@starwalk.tech).

Include what you can: the file or document, what you think is wrong, how to reproduce it, and the impact you expect.

## State of the project

StarWalk Horizon 0.1.0 is its first release. It is an early one, for trying out and not for production, and nobody outside the project has audited it. The design, the contracts in `docs/contracts/` and the build plans are public so that people can review them too. A flaw in a design or in a contract is as welcome a report as a flaw in code.

[Verifying releases](docs/verifying-releases.md) shows how to check a release. With the first stable release, 1.0, this file will also list the supported versions and the response times.

## Scope

In scope: the documents and the code in this repository. Of most interest:

- a way for a taken Horizon to run a command, or change data, on a server it manages;
- a way to make a server accept a change that no person approved with their key;
- getting a private key off a server, or getting the keys of a CA off the Horizon host;
- a way past the client certificate and login that every person goes through;
- secrets ending up on a command line, in a log, or in a stored file.

Out of scope: attacks that already need root on the Horizon host or on a server, as `docs/design.md` says, and flaws in AWS-LC, OpenSSH, Podman or the Rust crates themselves. Report those upstream. We still want to hear how StarWalk Horizon uses them.
