> Note added 18 Dec 2026 by the platform agent: this evaluation was written when the goal was a thin CA dashboard. The goal is now a full Coolify style platform (`docs/design.md`). Its findings on Coolify's architecture still stand and are why the design moves all authority off the platform host. Its feature list (section 1 and 5) is a useful map of what a platform must cover.

# coolify-rs evaluation for StarWalk

Evaluated on 2026-12-18 at commit `c0184d7` (branch `develop`). Read only: nothing was built, run, installed or committed.

## Verdict

**Use it only as a reference. Do not fork it.** Confidence: high on the architecture finding, medium on the effort numbers. coolify-rs is a careful, well documented port, but its whole design is the model StarWalk forbids. One process serves the web UI and API, runs the job runner, holds `APP_KEY` and the database credentials, decrypts root SSH keys and sends free form bash scripts to every node (`crates/coolify-remote/src/exec.rs:30-33`). Remote execution is reached from roughly 64 to 110 source files and about 200 call sites. Deployments need the Docker socket, so they need root on every node. The installer even gives the dashboard root SSH into its own host. Replacing "dashboard runs commands" with "dashboard queues requests, a trusted agent acts after human approval" means rewriting most of `coolify-jobs` (about 139k lines) and much of `coolify-api` (about 137k lines). Little would be left except the Svelte page shells and some auth patterns. The project's main value is compatibility with upstream Coolify's database, API and UI, and StarWalk would have to break all three. It also has one author, about five weeks of history and no commits since 2026-11-29. Borrow ideas from it, especially `coolify-remote`'s SSH hardening and the auth middleware. Write the StarWalk dashboard fresh, with a much smaller scope.

## 1. Layout

Cargo workspace, Rust edition 2024, toolchain 1.99 (`Cargo.toml`, `rust-toolchain.toml`). Line counts are `.rs` lines, from `wc -l`.

| Part | Source lines | Test lines | What it does | Generic or Coolify bound |
|---|---|---|---|---|
| `apps/coolify-rs` | 1,251 | | Server binary: `serve`, `boot`, schema and operator commands | Bound (reads Coolify env vars such as `APP_KEY`, `SSH_HOST_KEY_CHECKING`) |
| `crates/coolify-api` | 136,513 | 14,698 | Axum HTTP API (`/api/v1`) and the `/ui/api` bridge for the web UI, sessions, auth, terminal websocket | Bound. Reproduces upstream responses and error strings route by route |
| `crates/coolify-jobs` | 138,535 | 3,431 | Deployments, compose parser, databases and backups, proxies, Sentinel, scheduler, notifications, image scanning, integrations | Bound. Nearly every file names the upstream PHP class it ports |
| `crates/coolify-db` | 29,528 | 2,606 | sqlx queries over Coolify's own Postgres schema, schema guard, boot migrations | Bound. Uses Coolify's 83 table schema unchanged (ADR 0004) |
| `crates/coolify-compat` | 7,768 | 269 | Laravel and PHP formats: encrypter, Sanctum tokens, `json_encode`, PHP serialize, cron, TOTP, WebAuthn | Bound by design |
| `crates/coolify-remote` | 3,438 | 717 | Spawns OpenSSH, pins host keys, temporary key files, sudo rewrite, retries | Mostly generic, but keeps upstream's semantics and error strings |
| `crates/coolify-plugins` | 6,946 | 2,151 | WebAssembly plugin host (wasmtime), signed registry | Generic in shape |
| `crates/coolify-port` + `apps/coolify-port` | 4,424 | 93 | "Migration engine" that tracks upstream Coolify commits and drafts ports | Only useful for following upstream |
| `crates/coolify-domain` | 1,009 | 0 | Types and rules with no I/O (roles, grants) | Generic |
| `plugins/` | about 8,300 | | Plugin SDK, official plugins, examples | Separate workspace |
| `frontend/` | about 73,500 (Svelte and TS) | | Web UI | Bound. See below |
| `compat/` | 202 files | | Baselines, route inventory, differential tests against an official Coolify image | Only useful for compatibility |

**Web UI.** `frontend/` is Svelte 5 with Vite 8, TypeScript and Tailwind 4 (`frontend/package.json`). It has 351 `.svelte` files. ADR 0008 says it "reproduces upstream Coolify's interface", and each page names the Blade view it ports. Upstream's stylesheet, fonts and icons are vendored unmodified in `frontend/src/upstream/`. The built UI is served by the same Rust binary (`COOLIFY_RS_UI_DIR`). The terminal uses xterm.js.

**Generic parts:** `coolify-remote` hardening ideas, `coolify-domain`, the session and token middleware patterns, the plugin host. **Coolify bound parts:** everything else, including the schema, the API shapes, the UI markup and the deploy engine.

## 2. Server access

**Library.** No Rust SSH library. It runs the system `ssh` binary with `tokio::process::Command` and an argv array (ADR 0009, `crates/coolify-remote/src/exec.rs:713-790`). No local shell is involved on the control plane.

**On the node, there is a full shell.** Every run sends this remote command and then writes a script to stdin:

```
sh -c "if command -v bash >/dev/null 2>&1; then exec bash -se; else exec sh -se; fi"
```

(`exec.rs:30-33`). `Remote::run` takes `commands: &[&str]` and joins them into one script (`exec.rs:500-535`). For non root users a regex based rewrite inserts `sudo` line by line (`crates/coolify-remote/src/sudo.rs`, a port of upstream's `parseCommandsByLineForSudo`). File upload is a base64 heredoc piped into the same shell (`exec.rs:571-640`). Dynamic values are escaped with POSIX single quotes (`crates/coolify-remote/src/shell.rs:4`). So "no shell interpolation" in the README is true only on the control plane side. On the node, commands are shell text built with `format!`.

**Hardening that is real** (`exec.rs:740-790`): `-F /dev/null`, environment cleared except `PATH` and a private `HOME`, `BatchMode`, `IdentitiesOnly`, `IdentityAgent=none`, no agent or X11 forwarding, `ClearAllForwardings`, `PermitLocalCommand=no`, user and host character allowlists, destination after `--` (`exec.rs:660-693`), output caps of 16 MiB and 1 MiB, a deadline per run, a global concurrency limit of 32.

**Key storage.** Private keys live in `private_keys.private_key`, encrypted with `APP_KEY`. Before each run the key is decrypted into a zeroizing buffer and written to a random 0600 file under `<data>/ssh/keys`, then deleted (`exec.rs:695-711`). One exception: the installer generates the key for the dashboard's own host at `/data/coolify/ssh/keys/id.<user>@host.docker.internal`, appends its public key to the host's `~/.ssh/authorized_keys` (`scripts/install/install.sh:1082-1087`), and I found no code that deletes the private key file afterwards (`crates/coolify-jobs/src/first_run.rs` reads it). That directory is mounted into the container (`scripts/install/docker-compose.prod.yml:13`).

**Host keys.** Trust on first use. A scan connects with `StrictHostKeyChecking=accept-new` and no auth (`exec.rs:396-445`). The key is stored in `server_settings.ssh_host_key`. Later runs use `HostKeyAlias=coolify-<uuid>` and a per server known_hosts file. The default mode is `enforce`, stricter than upstream's `warn` (`apps/coolify-rs/src/main.rs:147-156`). It can be set to `warn` or `off` per instance or per server, or with `COOLIFY_RS_SSH_HOST_KEYS=ignore`. Cloudflare Tunnel servers use `ProxyCommand=cloudflared access ssh`.

**Where commands run.** All goes through `coolify_remote::Remote`, mostly via the `Srv` wrapper (`crates/coolify-jobs/src/server_ops/mod.rs:182-235`, `instant_remote` at `:454`). A grep finds 207 `.remote()` references and 73 `srv.run*`/`instant_remote` calls outside tests. Direct callers are in these 64 files:

* API and UI: `coolify-api/src/routes/{destinations,servers}.rs`, `terminal_ws.rs`, `ui_terminal.rs`, `ui_boarding.rs`, `ui_canvas.rs`, `ui_server_{destinations,general,host_key,ops,proxy}.rs`, `ui_settings.rs`, `ui_shared/{advanced,logs}.rs`
* Applications: `coolify-jobs/src/applications/{deploy,detect,lifecycle,ops,previews,status}.rs`, `applications/deploy/host_keys.rs`
* Compose: `compose_parser/{include,load,raw}.rs`
* Databases: `databases/{backup,backup_download,file_storage,import,mod,proxy,rclone,s3,ssl,storage,ui_ops,volume_backup}.rs`
* Servers: `server_ops/{acme,authorized_keys,checks,cleanup,github_runner_jobs,github_runners,host_key,install,log_drain,mod,patches,proxy,proxy_config,registries,sentinel}.rs`, `server_delete.rs`, `server_transfer.rs`, `validate.rs`, `updates.rs`
* Services and other: `services/{mod,status,storage,ui_ops}.rs`, `clone_volume_data.rs`, `file_browser.rs`, `kernel_resources.rs`, `scheduled_task.rs`, `storages.rs`

About 40 more files (for example `image_scan/*`, `applications/deploy/{build,git,compose_pack,secrets,servers_multi}.rs`) use the remote types or call through helpers under other names. I did not trace each of those. Rerun the grep to get the exact list:

```bash
grep -rlE "\.remote\(\)|srv\.(run|run_quiet|run_once|run_timeout)\(|instant_remote\(|RunOptions::|tty_invocation\(" --include='*.rs' crates apps
```

**Interactive access.** There is a browser terminal: a websocket opens `ssh` with `RequestTTY=yes` on the node (`crates/coolify-api/src/terminal_ws.rs:655`, `exec.rs:804-828`). There is also a file browser (`coolify-jobs/src/file_browser.rs`).

**Inbound from nodes.** The dashboard also listens for nodes: Sentinel pushes metrics to `/api/v1/sentinel/push` (`crates/coolify-api/src/routes/mod.rs:1953`). Node output (logs, `acme.json` with TLS private keys, `docker inspect`, compose files) is parsed in the main process (`server_ops/acme.rs`, `applications/status.rs`).

**How easy to replace with a queue.** Hard. The interface is "a list of shell lines", not a fixed set of verbs. I counted about 295 distinct operation labels with a rough regex, each a different script. Many flows read output and branch on it in the middle of a job (deploy, status, backups), so a queue with human approval would have to cut each job into approved steps or move the whole job onto the node. The browser terminal, file browser, log tail and proxy controls have no queued equivalent. Mechanically you could put a queue behind `Remote::run`, but an approver would then be approving raw bash, which is what rule 4 forbids. A fixed verb list means rewriting the callers, not the transport.

## 3. Secrets

**Encryption.** Laravel's encrypter: AES-256-CBC with an HMAC-SHA256 MAC over IV and value, constant time MAC check, key rotation through `APP_PREVIOUS_KEYS` (`crates/coolify-compat/src/encrypter.rs`). It is kept byte compatible with PHP Laravel so Coolify can read the same database.

**What is encrypted** (`docs/DATABASE_COMPATIBILITY.md` section 7): SSH private keys, environment variables and shared variables, deployment configuration snapshots, Git App secrets, S3 keys, cloud provider tokens, integration tokens, OAuth client secrets, SMTP and Resend secrets, notification secrets, `ssl_certificates.ssl_private_key`, standalone database passwords, Sentinel token, team invitation links, cloud init scripts and others.

**The key.** One key, `APP_KEY`, read from the process environment (`apps/coolify-rs/src/main.rs:210-218`). The installer generates it into `/data/coolify/source/.env` (`scripts/install/install.sh:999`), which is passed to the container as `env_file` (`docker-compose.prod.yml:17-18`). Postgres runs as a container on the same host (`scripts/install/docker-compose.yml`). No KMS, no HSM, no per tenant keys.

**API tokens.** Stored as SHA-256 of a 40 character random token (`crates/coolify-compat/src/sanctum.rs:52-60`). Not reversible from the database. Passwords use bcrypt. Browser session ids are 256 bit random and stored as SHA-256, and sessions are held in memory (`docs/KNOWN_LIMITATIONS.md:41`).

**A database read alone** gives: every user's email and bcrypt hash, token hashes (useless), every server's IP, port, SSH user and pinned host key, team structure, domains, compose files, build and start commands and other unencrypted config, and encrypted blobs. Without `APP_KEY` the blobs stay closed. But in the default install the database and `APP_KEY` sit on the same host, so most real database compromises will also reach the `.env` file.

**A code execution bug in the dashboard process** gives everything: `APP_KEY` and the database password from the environment, so every SSH private key, which is root or sudo on every managed node, plus every Git token, S3 key, cloud API token, DNS token and environment secret of every team. It also gives root on the dashboard's own host through the installer key described in section 2. This is the exact outcome rule 2 and rule 4 exist to prevent.

## 4. Authentication and authorization

* **Users and sessions.** Email and password with bcrypt, dummy verification for unknown users, TOTP 2FA with replay protection, passkeys (`coolify-compat/src/webauthn.rs`), OAuth and OIDC providers, login throttling of 5 a minute per email and IP (`docs/SECURITY_MODEL.md` section 6). Cookies are `HttpOnly`, `SameSite=Lax`, `Secure` only behind HTTPS or with `COOLIFY_RS_SECURE_COOKIES=true`. CSRF token on every non GET. CSP `default-src 'self'`. The first account to register owns the instance. Password registration can be turned off (`crates/coolify-api/src/ui_auth.rs:139-145`).
* **Teams.** Roles owner, admin, member on `team_user`. Team 0 is the instance admin team. Since upstream 4.6.0 there are per member and per token "access grants" that narrow visibility to projects, environments or resources (`crates/coolify-db/src/access.rs`).
* **API tokens.** Sanctum style, bound to one team, abilities `read`, `read:sensitive`, `write`, `write:sensitive`, `deploy`, `root`. Membership and role are rechecked on every request (`crates/coolify-api/src/auth.rs:273-300`), so a demoted member's old token loses power. There is no API rate limiting (`docs/KNOWN_LIMITATIONS.md:57`).
* **Is every query scoped to the team?** Not at the query layer. Scoping happens in handlers. Team filtered finders exist (for example `applications::find_in_team`, `crates/coolify-db/src/applications.rs:130-142`), but unscoped finders also exist and are used: `find_by_id` and `find_with_trashed` have 113 call sites in `coolify-api/src`, and `servers::find_any_team` (`crates/coolify-db/src/servers.rs:120`) is used for the Sentinel push, authenticated by an `APP_KEY` encrypted token (`crates/coolify-api/src/routes/server_proxy.rs:1085-1103`). The id lookups I sampled load ids that came from an already scoped parent row, so I found no bug. I did not audit all 113.
* **Grant visibility fails open.** `project_visible`, `environment_visible` and `resource_visible` read a task local and return `true` when it is not set (`crates/coolify-db/src/access.rs:420-440`). Background jobs see every row by design. A new handler that forgets to enter the scope would show everything in the team. This is within one team, not across teams.
* **Cross team.** `SwitchToResourceTeam` only switches to teams the user belongs to (`crates/coolify-api/src/resource_team.rs`). There are cross team and permission tests (`crates/coolify-api/tests/permissions_4_5_3.rs`, `access_grants.rs`, `auth_chain.rs`). I found no way to cross teams, but I did not do a full audit.
* **Security model note.** Upstream treats user supplied build, start, pre and post deploy commands and `custom_docker_run_options` (for example `--cap-add SYS_ADMIN`) as features, not vulnerabilities (`docs/SECURITY_MODEL.md` section 3). Any team admin can therefore run arbitrary code on the team's servers, by design.

## 5. Deployments

A deploy is a port of upstream's `ApplicationDeploymentJob` (`crates/coolify-jobs/src/applications/deploy.rs` plus `deploy/`, about 12,400 lines). It is queued in the `application_deployment_queues` table, then run as a tokio task in the dashboard process behind a process wide lock (`applications/queue.rs:1-15`). A restart drops running deployments (`docs/KNOWN_LIMITATIONS.md:45`). Steps on the node, all over SSH:

* Start a `coolify-helper` container with `-v /var/run/docker.sock:/var/run/docker.sock` and the registry config (`deploy.rs:1757`).
* `docker exec` into it for `git clone`, then build with Docker, buildx, Nixpacks or Railpack, or pull an image.
* Write `docker-compose.yaml` and `.env` to the node, then `docker compose up`, rolling update and health check loop.
* Run the user's pre and post deployment commands with `docker exec` in the app container (`deploy/commands.rs:77-107`).

Root level power is needed for:

* Everything that touches the Docker socket. Docker socket access is root equivalent: helper containers, builds, compose, cleanup (`server_ops/cleanup.rs:105`).
* Sentinel, run with the Docker socket, `--pid host` and `--userns host` (`server_ops/sentinel.rs:290`).
* The Traefik or Caddy proxy, which mounts the Docker socket read only (`server_ops/proxy_config.rs:959, 996`).
* Server install, which pipes `curl https://get.docker.com` into `sh` (`server_ops/install.rs:185-197`).
* Writing under `/data/coolify`, managing `authorized_keys` (`server_ops/authorized_keys.rs`), OS patch checks and updates (`server_ops/patches.rs`).
* The browser terminal, which is a root shell when the SSH user is root.

TLS for apps is done by Traefik or Caddy ACME on each node. The dashboard reads, backs up and restores `acme.json`, which holds the certificate private keys (`server_ops/acme.rs`).

## 6. Dependencies and health

* **Main dependencies** (`Cargo.toml`): tokio, axum 0.8, tower-http, sqlx 0.8 on Postgres with rustls, reqwest with rustls, wasmtime 50, lettre, aes and cbc, hmac, sha2, argon2, bcrypt, rsa 0.9, p256/p384/p521, ed25519-dalek, ssh-key, zeroize, fancy-regex. Frontend: Svelte 5, Vite, Tailwind, Monaco, xterm.js.
* **Accepted advisories** (`.cargo/audit.toml`): RUSTSEC-2023-0071 (rsa Marvin attack), RUSTSEC-2026-0387 (crypto-bigint timing), RUSTSEC-2026-0459 (libsqlite3-sys, not built). Each has a written reason.
* **Unsafe code.** `unsafe_code = "forbid"` at workspace level (`Cargo.toml:69`), and every crate inherits the workspace lints. A grep found no `unsafe` blocks.
* **Tests.** 1,746 `#[test]`/`#[tokio::test]` functions, 286 of them in `tests/` folders. Many need a Postgres (`COOLIFY_RS_TEST_DATABASE_URL`) and some need an SSH test host (`COOLIFY_RS_TEST_SSH`). These run without Coolify. The differential tests in `compat/diff/` (Python and Node scripts) and `compat/ui/` need an official Coolify image running beside coolify-rs. I did not run any test.
* **CI** (`.github/workflows/ci.yml`): fmt, clippy with `-D warnings`, the full test suite with Postgres and an SSH container, frontend type check and build, `npm audit`, `cargo audit`, gitleaks, a Docker image build, and an upstream tracking job. I could not see whether CI passes.
* **History.** 488 commits, one author (Azeem Hassni), first commit 2026-10-27, last commit 2026-11-29. Releases track upstream versions (`4.7.9-rs.2` matches Coolify 4.7.9). That is about 350k lines of Rust plus about 73k lines of frontend in five weeks from one person. No commits in the 19 days before this review. The repository URL in `Cargo.toml` is marked "provisional". The brief says the project was created in November 2026; the git history starts on 2026-10-27.
* **Open issues.** Not checked. I only read the local checkout and did not query GitHub.
* **Ties to upstream.** Very strong, and deliberate. It uses Coolify's schema unchanged, refuses writes on a database from a different Coolify version (read only mode), stores PHP class names in polymorphic columns, keeps Laravel's encryption format so Coolify can take the database back, matches API responses and even error strings, and copies the UI markup and stylesheet. `coolify-port` and `compat/` exist only to follow upstream.
* **What breaking compatibility costs.** Migration in place from Coolify, the "Coolify can take it back" exit, the differential test suite as a correctness oracle, the upstream template catalogue and future upstream ports. For StarWalk, none of these serve the stated goal. Breaking them also removes most of the reason this code is shaped the way it is.
* **Name.** "Coolify" belongs to coolLabs (`NOTICE`). A fork would need to drop the name and the vendored look.

## 7. Fit

Sizes are rough, for one experienced Rust developer, and assume StarWalk already has the node agent and its forced command transport. I did not see StarWalk's code, so the server access row is the least certain.

| Area | Decision | Rough size | Why |
|---|---|---|---|
| UI | Rewrite, borrow layouts and components | 3 to 5 weeks for projects, domains, servers, TLS | 351 Svelte files ported from Coolify's Blade views, tied to the `/ui/api` bridge and to live server actions (terminal, file browser, logs) |
| Data model | Rewrite, use Coolify's schema as a reference | 1 to 2 weeks | 83 Laravel tables with PHP class names in polymorphic columns, versioned to upstream migrations |
| Jobs | Rewrite | 2 to 3 weeks for a durable queue with approval states | In process tokio tasks, lost on restart, and they run SSH directly |
| API | Rewrite endpoints, keep the auth chain patterns | 2 to 3 weeks | Endpoint shapes copy Coolify. The token hashing, per request role recheck and ability checks are worth copying |
| Server access | Rewrite (replace with StarWalk agent verbs) | 2 to 4 weeks for a first verb set, if the agent already exists. Could not estimate otherwise | Free form bash over SSH, about 295 operation labels, a browser terminal, root keys in the dashboard. This is the opposite of rule 4 |
| Secrets | Rewrite | about 1 week | One `APP_KEY` beside the database, decrypted node keys in the dashboard process. Under StarWalk's model the dashboard should hold no node credentials at all |
| Deploy engine | Rewrite, or leave out of the first version | 6 weeks or more for a minimal one that runs on the node behind agent verbs. Low confidence | About 12,400 lines of shell building plus the compose parser, and it needs the Docker socket |

## What I did not verify

* I did not build, run or test anything, so I cannot say the code compiles, that the tests pass, or that the README's performance table is accurate.
* I did not check GitHub issues, pull requests, CI results, stars, or whether the project is still maintained beyond the local git log.
* I did not audit all 113 unscoped id lookups in `coolify-api` or every handler for team scoping. I sampled a few.
* I did not trace every remote command. The file list in section 2 is from grep and misses calls that go through helpers under other names.
* I did not confirm whether the installer's host key file under `/data/coolify/ssh/keys` is removed somewhere other than `first_run.rs` and `main.rs`.
* I did not review the plugin host (`coolify-plugins`, wasmtime) for sandbox escapes. ADR 0011 says plugins cannot run commands on servers. I did not verify that in code.
* I did not review the frontend for XSS beyond reading the CSP described in `docs/SECURITY_MODEL.md`.
* I did not check license compliance in detail beyond reading `LICENSE` (Apache-2.0) and `NOTICE`.
* Effort estimates are judgement, not measurement, and do not include StarWalk's own agent work, which I have not seen.
