> Superseded on 18 Dec 2026, when Rohan set the goal of a full platform. Kept for history. See docs/design.md and docs/roadmap.md.

# Phase 1: the viewer

Scope for the first build. A proposal for the dashboard agent to turn into a plan for Rohan.

## What it delivers

1. **`starwalk-dashboard-recv`**: the receiver. An SSH forced command. Reads a snapshot from stdin under a size cap, verifies it, stores it atomically, keeps the last N, replies `OK` or `ERR`. No network code of its own.
2. **A snapshot verifier and parser library**: checks the detached signature with the export public key, checks `format`, `version`, sequence and time, then parses. Fuzzed. Parsing runs in a separate low privilege process from the one that serves the web.
3. **The renderer**: turns the latest snapshot into one self contained static HTML file. No JavaScript, no external requests. Usable on its own, hosted by any static web server.
4. **`starwalk-dashboard-web`**: the live read only viewer. mTLS, client certificates issued by the CA. Pages: overview (what needs attention), certificates, nodes, routes, the CA's own expiry, and the snapshot's age. Server rendered, no JavaScript build chain.
5. **Docs**: install on a dashboard host, how to connect a CA to it, and a table of what an attacker gets, in the same style as docs/security.md in core.
6. **CI**: format, clippy with warnings denied, tests, `cargo deny`, fuzz targets built.

## Not in phase 1

Any action. Any write path back to a CA. Any SSH client. Any deploy feature. Any password login. SSO, roles and per team views (enterprise). A database server.

## Acceptance

- A snapshot signed with the wrong key, an old sequence number, a future time, an unknown version, an oversized body or garbage is refused, and each refusal is tested.
- The viewer shows nothing until a verified snapshot exists, and says how old the data is.
- A certificate whose snapshot says `expired` or `expiring` appears first, with its node and expiry date.
- No page shows free text from a node as HTML.
- A client without a valid certificate from the CA gets no page.
- The receiver cannot be made to write outside its store, whatever the input.
- The whole thing runs on a small VM with no database server and no outbound network access.

## Dependencies on core

The snapshot format, the export key and the CA side push do not exist yet. They are requests 1 to 3 in docs/core-contract.md. Until core ships them, develop against test snapshots made by a small test tool in this repo that follows the format in the contract. The dev agent owns the real format and will tell you when it changes.

## Order of work (suggested)

1. The format and verifier, with fuzz targets and test snapshots.
2. The receiver, with tests against hostile input.
3. The renderer.
4. The live viewer and its client certificate login.
5. Docs and the attacker table.
6. An end to end test with a real CA in a lab, once core can push.
