# S5: sealing the CA keys with systemd-creds

Run on 19 Dec 2026 on Debian 13 in a Lima virtual machine (systemd 257.13, no TPM, aarch64). Throwaway users and units, all removed afterwards. The same scripts then ran on Ubuntu 24.04.5 (systemd 255.4) and gave the same results. The question: the issuer is an unprivileged user, so who seals its keys, who opens them, and what happens on an older systemd?

## Answer

| Question | Result |
|---|---|
| Who encrypts? | Only root. An unprivileged user cannot: `systemd-creds encrypt` and `decrypt` both stop with `InteractiveAuthenticationRequired`, even with the null key. So the issuer cannot seal its own keys. **Holds with a change.** |
| Who decrypts? | systemd itself, as PID 1, when the unit starts. `LoadCredentialEncrypted=access-ca-key:/path` is read as root, and the plaintext appears in a memory backed directory, `/run/credentials/<unit>/`, as a file with mode 0440 owned by root and an ACL for the service user. The service never runs `systemd-creds` and cannot see the sealed file or its folder. Another user is refused. **Holds as written.** |
| Does it fail closed? | Yes. A missing file, a file sealed under another name, one changed byte and a different host key each stop the unit before it starts, with status 243/CREDENTIALS. |
| Does it work under the C9 hardening list? | Yes. With `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateNetwork`, `SystemCallFilter=@system-service`, an empty capability set, `MemoryDenyWriteExecute` and the rest, the key was still readable. |
| Older systemd? | `LoadCredential=` of a root only plain file gives the service the same directory, the same path and the same refusals. It exists from systemd 247 (from systemd's release notes, not tested here). Sealing proper needs 250. C9 supports nothing older than 247, so Ubuntu 22.04 (249) is the one system that falls back. **Holds with a change:** the fallback is a root only file read through `LoadCredential=`, and not a file the issuer opens itself. |

## What the contract must change

1. **C7 3.2 and C9 5.2 and 12.** The fallback is `LoadCredential=` of a root only file. The issuer then has one way to read its keys in both cases: the files `access-ca-key` and `agent-ca-key` in `$CREDENTIALS_DIRECTORY`. Only the unit differs.
2. **C9 6, the layout.** Sealed files, and the plain fallback files, live in a root only folder, `/var/lib/starwalk/sealed/` (root, 0700). The issuer's own folder holds no key at rest.
3. **Root seals, from bytes it pulls.** A new operation on the root only socket returns the two keys once for each `init` and refuses after that. Root pipes them into `systemd-creds encrypt --with-key=host --name=<name> - <file>`. No plaintext file is written. Root must never seal a staged file from a folder the issuer owns: a symlink would make root seal any root file, and the credential would hand it back to the issuer.
4. **Unit shape.** The issuer starts at install, before any key exists, and `LoadCredentialEncrypted=` fails the unit when the file is missing. So the credential lines go in a drop-in that root writes when it seals, followed by a restart of the issuer. Seal at `swh golive`. Until then the keys live in the issuer's memory only. If the issuer restarts in that window, setup runs `init` again, which C9 8 already allows.
5. **Backup (G10).** A sealed file opens only with this host's key, so `swh backup` cannot just copy it. Proposal for batch D: root decrypts the two keys and writes them encrypted with an admin passphrase (argon2id and AES-256-GCM, both already in the dependency list). Without that, a restore on a new host means new CAs, new packages for everyone, and a new enrolment of every node, because nodes pin the agent CA root.

## Method and numbers

- `systemd-creds setup` made the host key: `/var/lib/systemd/credential.secret`, mode 0400, root, 4096 bytes of key.
- A 64 byte test key was sealed to a 227 byte file (`--with-key=host`, mode 0600 with `umask 077`). `--with-key=auto` chose the host key too, because the machine has no TPM.
- Sealing from a pipe (`... | systemd-creds encrypt - file`) works, and root's `decrypt` returned the same bytes.
- The service saw the same bytes (SHA-256 matched), on a `tmpfs`. It could not read the sealed file or list its folder. Another system user got "Permission denied" on the credential directory.
- Every use prints "not located on encrypted media, using anyway": the host key sits on the same disk as the sealed files.
- Test units: `Type=oneshot`, `User=` a system user, `LoadCredentialEncrypted=` or `LoadCredential=`.

## What I could not test

Systemd older than 255 (the 247 and 250 dates come from release notes), a TPM, a reboot, the real issuer, and the root socket (the pull is a design, not code). Ubuntu 24.04.5 (systemd 255.4) gave the same results for all of it, with one difference in wording: an unprivileged `systemd-creds encrypt` stops with "Permission denied" on the host key and not with `InteractiveAuthenticationRequired`.

## Again on x86_64, 20 Dec 2026

Debian 13 on x86_64 with systemd 257, in a virtual machine with no TPM device: the same results. Only root sealed, the service read its key in memory only, a changed byte, a missing file and a file sealed under another name each stopped the unit with status 243, and the plain file fallback worked. Still not tested: a TPM, and systemd older than 255.


## What an attacker gets

| If this goes wrong | An attacker gets |
|---|---|
| A copy of a sealed file, or of a backup of the data folder | Ciphertext. It is useless without the host key file |
| A copy of the whole disk, or root on the host | Both CA keys, because the host key is on the same disk. A TPM would change that. Not tested |
| A taken issuer process | The keys in its memory, as C7 15 already says |
| A taken web, agent, parse or setup process | Nothing. The credential directory refuses them, and `systemd-creds` refuses them |
| Root seals a file from a folder the issuer controls | Any file root can read, handed back to the issuer through the credential. This is why root pulls over a socket |
| A host that has only `LoadCredential=` (Ubuntu 22.04) | Both keys from a stolen disk or backup of the sealed folder. The installer says so |
| A moved or altered sealed file | An issuer that does not start, so no certificate is made |
