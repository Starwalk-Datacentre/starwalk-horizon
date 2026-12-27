# C7 Access

Status: **frozen.** Written by the platform agent, 18 Dec 2026. Batch C approved by Rohan, 18 Dec 2026: asked "Approve batch C?", he answered "Approve it". A change starts as a dated revision in `conventions.md` section 11. Revision 4 of 19 Dec 2026 (batch D) was approved by Rohan on 19 Dec 2026: asked "Approve batch D?", he answered "Approve it". Revision 8 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply contract revision 8?", he answered "Apply it". Revision 9 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply contract revision 9?", he answered "Apply it". Revision 23 of 24 Dec 2026 was approved by Rohan on 24 Dec 2026: asked "Do you approve contracts revision 23, points A to J?", he answered "Approve it". Revision 24 of 25 Dec 2026 was approved by Rohan on 25 Dec 2026: asked "Do you approve the design and contracts revision 24, so I start with part 1?", he answered "Start building". Revision 27 of 26 Dec 2026, contract C11, was approved by Rohan on 26 Dec 2026: asked "Do you approve contract C11, the CA link, with the changes it names?", he answered "approve c11". Revision 30 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Should 0.1.2 wait for this fix, with contracts revision 30, points A to D?", he answered "Yes, fix it first". Revision 31 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Do you approve C12 with my view on the six choices, and C11 changes A to C?", he answered "Approve all". See `conventions.md` section 11.

**Revisions 23 and 24 are approved and not built yet.** This text is what gets built next. What release 0.1.0 does is in [this file at the tag `v0.1.0`](https://github.com/Starwalk-Datacentre/starwalk-horizon/blob/v0.1.0/docs/contracts/access.md).

Uses `conventions.md` (C1) and `agent-protocol.md` (C5). The screens for this contract are in the design canvas: Setup 2, 5 and 6, Sign in, People and access, Add person.

## 1. Purpose

Two layers, as Rohan asked: a certificate first, then a login. A browser without a certificate sees nothing. A person with the certificate still has to log in. This contract fixes the certificates, the package that carries one to a person, the activation code, the login, the sessions, how access is cut off, and how it is recovered.

Access to Horizon alone puts nothing new on a server. That needs an approval that people signed (C2). What it does give, to an Admin and an Operator, is the click: the daily actions, for what people have approved (C2 9).

## 2. Who writes it and who reads it

| Who | Does |
|---|---|
| The issuer, `starwalk-horizon-issuer` (user `swh-issuer`) | Holds both CA keys. Makes certificates, packages and the denylist. Nothing else opens a CA key |
| The web process, `starwalk-horizon-web` (`swh-web`) | Ends TLS for people, checks the certificate, the denylist and the login, keeps sessions |
| The agent listener, `starwalk-horizon-agent` (`swh-agent`) | Checks node certificates and the denylist (C5) |
| The setup program (`swh-setup`) | Asks the issuer for the first certificates and package (C9 8) |
| Root, with `swh` | Recovery (section 11), and the commands in C9 10 |

## 3. The two CAs and the issuer

Horizon has two certificate authorities, made at setup. Neither is trusted by anything outside Horizon.

| | Access CA | Agent CA |
|---|---|---|
| Signs | Person certificates, and the certificate of the people listener | Node certificates, and the certificate of the agent listener |
| Key | ECDSA P-256 | Ed25519 |
| Why this key | Every browser and system accepts P-256 | Our own programs speak to each other, and Ed25519 is the key type of C5 |
| Trusted by | The browsers and systems of the people who import its root | The agent listener and the node agents. Nothing else |
| Name constraints | Yes (3.1) | No |

Both are self signed roots that last 10 years. Their extensions are `basicConstraints` critical `CA:TRUE, pathlen:0`, `keyUsage` critical `keyCertSign, cRLSign`, and `extendedKeyUsage` `clientAuth, serverAuth`. The access CA adds the name constraints. The common name is the organisation's name, cut to 50 characters, then ` access CA` or ` agent CA`.

### 3.1 The name constraints of the access CA

People import the access CA root into their browser or system. If its key leaked and the root had no limit, a thief could make a trusted certificate for any website, for every one of those people. So the root carries critical name constraints that allow Horizon's own address and nothing else.

A constraint on the address alone does not do it. It was tested: with only an IP address permitted, OpenSSL 4 and macOS both accepted a certificate for `evil.example.com`. A constraint limits only names of its own kind. So the profile permits Horizon's address, and for every other kind of name it permits one value that can never exist:

| Kind of name | Horizon with an IPv4 address | Horizon with a DNS name |
|---|---|---|
| iPAddress, IPv4 | the address, `/32` | `0.0.0.0/32` |
| iPAddress, IPv6 | `::/128` | `::/128` |
| dNSName | `invalid` | the name, which also allows its subdomains |
| rfc822Name | `invalid` | `invalid` |
| uniformResourceIdentifier | `invalid` | `invalid` |

`.invalid` is reserved and never resolves. `0.0.0.0` and `::` are the unspecified addresses, which no certificate is made for.

The cost is that the address is fixed when setup makes the CA. A new address needs a new access CA, a new import of its root and a new package for everyone. Version 1 has no command for it. The wizard says so, and advises a DNS name rather than a bare IP address, because a name can stay with Horizon when the server moves.

What was tested, with the files in `examples/access/`:

| Verifier | A certificate for another IP address, DNS name, IPv6 address, email or URI | A person certificate with a common name only | A person certificate with a name inside the permitted ones |
|---|---|---|---|
| OpenSSL 4.1.1 | refused | accepted | accepted |
| LibreSSL 3.3.6, the tool in macOS | refused | refused: it reads the common name as a host name | accepted |
| macOS 27.2.1, Security.framework | refused | accepted | accepted |
| rustls-webpki 0.103.17, the verifier of Horizon's listeners and of the node agent | refused | accepted: it ignores the common name | accepted |
| OpenSSL 3.0.13 and 3.5.10 (Ubuntu 24.04, Debian 13) | refused | accepted | accepted |
| GnuTLS 3.8.9 (Debian 13) | refused, except a URI name: it does not check URI names, which no TLS client matches a server by | accepted | accepted |
| NSS with its `vfychain` (Debian 13) | refused | accepted | accepted |

So every person certificate carries one alternative name (section 4). rustls-webpki also refuses any email or URI name when the CA constrains that kind, even a permitted value, which does no harm because Horizon issues none. LibreSSL 3.3.6 accepts `xhorizon.example.com` under a permitted `horizon.example.com`, which is not the permitted name, so the tool in macOS cannot be used to check the constraints. The other verifiers refuse it. Windows, Firefox and Chrome were not tested.

The agent CA has no name constraint. Only Horizon and the node agents trust it. A limit to Horizon's own address would not stop a thief who holds its key, because that address is the one name they would want. Leaving it out also means that a new address does not touch the trust on the nodes.

### 3.2 Keys and the issuer

Both CA keys are made by the issuer and sealed to the host by root, with `systemd-creds`. The issuer cannot seal them itself: only root can use the host key (spike S5). At `swh golive`, root pulls the two keys from the issuer once (`export-keys`, section 12), pipes them into `systemd-creds encrypt --with-key=host`, and writes the sealed files in `/var/lib/starwalk/sealed/` (root, 0700), where the issuer cannot see them. The issuer's unit loads them with `LoadCredentialEncrypted=`, so systemd opens them at start and gives the issuer a file in a memory backed folder that only it can read: `$CREDENTIALS_DIRECTORY/access-ca-key` and `agent-ca-key`. Where the host has no `systemd-creds` (systemd 247 to 249, such as Ubuntu 22.04), the same folder holds the two keys as plain files that only root can read, the unit loads them with `LoadCredential=`, the issuer reads the same two paths, and the installer says which case it is (C9). Until golive, the keys of a setup in progress are only in the issuer's memory. Only the issuer process opens them. Sealing protects the keys in a copy of the data folder or in a backup. It does not protect them from root on the host, or from a copy of the whole disk, because the host key is on the same disk.

The issuer takes typed requests on local sockets (section 12) and answers with certificates. **It never parses a certificate request in ASN.1.** A node's request is a public key and a proof (C5 9). A person's key is made by the issuer itself.

## 4. The certificates

Every certificate has a serial of 128 random bits, written as 32 lowercase hex characters, and no CRL or OCSP pointers. In the certificate the serial is a positive DER INTEGER, so its content is 1 to 17 bytes: a leading zero byte is dropped, or added when the top bit is set. A reader pads it to 16 bytes. It refuses zero, a negative number, a form that is not minimal and anything over 128 bits, and it never cuts one. The verifier library's own reader accepts all of those forms (spike S2), so the rule lives in our code. Times are UTC. `notBefore` is the time of issue less 5 minutes, for clocks that are a little behind.

| | Person | People listener | Node | Agent listener |
|---|---|---|---|---|
| Signed by | Access CA | Access CA | Agent CA | Agent CA |
| Key | P-256, made by the issuer | P-256, made by the issuer | Ed25519, made on the node | Ed25519, made by the issuer |
| Subject | `CN=<person name>` | `CN=<address>` | `CN=node-<name>` | `CN=<address>` |
| Alternative names | one dNSName: `<name>.<address>`, or `<name>.invalid` when the address is an IP | the address, as `dNSName` or `iPAddress`. An `iPAddress` comes with one dNSName, `listener.horizon.invalid` | none | the address |
| `extendedKeyUsage` | `clientAuth` | `serverAuth` | `clientAuth` | `serverAuth` |
| `keyUsage` | critical `digitalSignature` | critical `digitalSignature` | critical `digitalSignature` | critical `digitalSignature` |
| `basicConstraints` | critical `CA:FALSE` | same | same | same |
| `subjectKeyIdentifier` | not critical | same | same | same |
| `authorityKeyIdentifier` | not critical | same | same | same |
| Lasts | 365 days | 90 days | 90 days | 90 days |
| Renewed | By a new package, offered at 60 days left (section 9) | By the issuer at 30 days left | By the node, over its session (C5 9) | By the issuer at 30 days left |

The second name of a listener on an IP address is there only so that no verifier reads its common name as a host name. Nothing else uses it. No person certificate can carry it, because a person's name holds no dot.

A person's name is the certificate's common name and the name in policies (C3). It is any `name`. A Viewer or an Auditor is not called an admin, and the prefix `admin-` that design section 2 showed is not needed. The alternative name of a person exists only so that a verifier that reads the common name as a host name finds one the CA permits (3.1). Nothing else uses it.

### 4.1 Worked example

The certificates are in `examples/access/`, with the OpenSSL files that made them. They were made for this document with OpenSSL 4. The person's certificate:

```
subject=CN=admin-ops
issuer=CN=example-org access CA
serial=5c1e7b4d0a93f2e86d1b3c5a7f409a02
Basic Constraints: critical  CA:FALSE
Key Usage: critical          Digital Signature
Extended Key Usage:          TLS Web Client Authentication
Subject Alternative Name:    DNS:admin-ops.invalid
valid 18 Dec 2026 14:05 to 18 Dec 2027 14:10 UTC, ECDSA P-256
```

and the root that signs it:

```
subject=CN=example-org access CA, valid 10 years, ECDSA P-256
Basic Constraints: critical  CA:TRUE, pathlen:0
Key Usage: critical          Certificate Sign, CRL Sign
Extended Key Usage:          TLS Web Client Authentication, TLS Web Server Authentication
Name Constraints: critical   Permitted: IP:10.0.0.5/255.255.255.255, IP:::/128,
                             DNS:invalid, email:invalid, URI:invalid
```

OpenSSL prints the IPv6 constraint in full, as eight groups. The listener and node certificates end on 18 March 2027 and the person's on 18 December 2027. A check made after that needs `-attime`. The first four pass. The last four must fail, and do:

```
openssl verify -CAfile access-ca.pem -purpose sslclient person.pem
openssl verify -CAfile access-ca.pem -purpose sslserver access-server.pem
openssl verify -CAfile agent-ca.pem  -purpose sslclient node.pem
openssl verify -CAfile agent-ca.pem  -purpose sslserver agent-server.pem
openssl verify -CAfile access-ca.pem -purpose sslserver person.pem         # a person is not a server
openssl verify -CAfile agent-ca.pem  -purpose sslclient person.pem         # the wrong tree
openssl verify -CAfile access-ca.pem -purpose sslclient node.pem           # the wrong tree
openssl verify -CAfile access-ca.pem -purpose sslserver agent-server.pem   # the wrong tree
```

`access-server.pem` was made before revision 8 and has one alternative name, so OpenSSL 3 refuses the second line. The files are not remade: the access CA key of the examples was not kept, and a new one would change the person certificate that the examples of C8, C9 and C10 are built on.

## 5. The access package

What a person gets is one file, `starwalk-access-<name>.p12` (PKCS#12), and a passphrase.

- **Contents:** the person's certificate, its private key, and the access CA root. The friendly name is `StarWalk <organisation> <name>`.
- **Made in memory.** The issuer makes the key and the file in memory and hands them to the program that serves the download. The file is offered once, within 15 minutes, and then wiped. It is never written to disk. A lost package is not recovered. A new one is made.
- **The passphrase** is 5 words from a list of 7776 words, lowercase, joined by hyphens. That is 64 bits. It is shown once and never stored. It is ASCII only and never empty. It goes into the keys as UTF-16BE with a terminating zero pair, as RFC 7292 says. Every other form fails on the systems tested, and an empty passphrase means two different things to macOS (spike S3).
- **The profile is fixed,** so that two programs make one file. The algorithm is `pbeWithSHAAnd3-KeyTripleDES-CBC` of RFC 7292 (OID `1.2.840.113549.1.12.1.3`, which OpenSSL calls `pbeWithSHA1And3-KeyTripleDES-CBC`), with 100000 iterations in the MAC and in both encryptions, and 16 byte salts. The key is one shrouded key bag. The person's certificate and the root are in one encrypted data content. The MAC is SHA-1 over the whole authenticated safe. `localKeyID` is the SHA-1 of the person's certificate, and `friendlyName` is on the key and on that certificate. Everything is DER.
- **Reading.** `sw` reads the package with a reader of its own, and the file comes from Horizon, so it is hostile input. The reader refuses a file over 64 KiB, an iteration count outside 1 to 1000000, a salt outside 8 to 64 bytes, more than 4 contents or 8 bags, a file with no MAC, any other algorithm or bag type, and bytes left over. It checks the MAC before it decrypts anything.

That profile is old on purpose. It is the only one that macOS accepted in the test made for this contract, on macOS 27.2.1 with packages made by OpenSSL 4:

| Package | macOS 27.2.1 |
|---|---|
| 3DES and SHA-1 MAC, 100000 and 600000 iterations | Imported. About 1 second and 3 seconds |
| 3DES and SHA-1 MAC, wrong passphrase | Refused: "MAC verification failed" |
| AES-256 (PBES2) with a SHA-1 MAC | Refused: "Unknown format in import" |
| AES-256 (PBES2) with a SHA-256 MAC, OpenSSL's default | Refused: "MAC verification failed" |
| 3DES with a SHA-256 MAC | Refused: "MAC verification failed" |

The weak key derivation is covered by the passphrase. The file travels by one route and the passphrase by another, and the person has to sign in as well. A thief with the file needs the passphrase, and then still needs the password.

Windows, Linux and Firefox were not tested. This profile is the most widely accepted one, and a failure there would be a reason to add a second profile. This is an open point.

After the import the system does not yet trust the root. On macOS the identity is listed as not valid until it does (tested: the import succeeds and `security find-identity -v` shows no valid identity). The wizard shows the steps for each system (the screens). On macOS the person sets the access CA root to always trust for SSL.

## 6. Activation and states

A person is in one of three states: `pending`, `active` or `revoked`.

- **Added by an admin:** `pending`. They get a package, its passphrase and an activation code.
- **The code:** 8 characters of Crockford base32 in capitals, written in two groups of four, `K7Q2-M9XP`. Typing is case blind and ignores the hyphen. 40 bits.
- **One use, 24 hours, 5 tries.** It is accepted only on a connection whose certificate belongs to that person, and only while they are `pending`. After 5 wrong tries, or 24 hours, it is void and the admin makes a new one.
- **At activation** the person chooses a password and becomes `active`. The admin never sees it.
- **The first person,** made in setup, chooses the password in the wizard and is `active` from the start. They have no code.
- **A password reset** by an admin makes the person `pending` again with a new code. Their certificate stays.
- **A new package for someone who is `active`,** made by an admin because the package was lost: the old serial goes on the denylist at once with the reason `lost`, and the person stays `active`. They import the new package and sign in with the password they have.
- **Revoked:** the serial goes on the denylist (section 10), the sessions are deleted, and the person cannot come back. A person who returns is a new person.

## 7. The handshake and the login

### 7.1 The handshake

TLS 1.3 only, on the people port (8443 by default). No session is resumed, so every handshake checks the certificate again. The server shows the certificate of the people listener. It asks for a client certificate and names the access CA as the issuer it accepts, so a browser offers only matching certificates. A client that sends none, or one that does not chain to the access CA, or is out of date, or lacks `clientAuth`, gets a fatal alert and no HTTP.

After the handshake and before any page, the web process checks three things. The serial is not on the denylist. The certificate is one the issuer made for a person: its serial and the SHA-256 of the whole certificate are the ones the web process recorded for them. The person is not `revoked`. If any fails, it closes the connection and sends nothing. The second check means that a leaked access CA key alone does not let a thief make a certificate Horizon accepts. The digest is needed because serials are not secret: with the key, a thief can copy a recorded serial into a new certificate, and spike S2 showed such a certificate getting through on the serial alone.

### 7.2 The login

With no session, the web process shows the login page. The form shows the username read only: it is the certificate's name.

- **Password.** At least 12 and at most 128 characters. Not on the shipped list of the 10000 most common passwords. Not equal to the username.
- **Hash.** argon2id, memory 64 MiB, 3 passes, 1 lane, a 16 byte random salt, a 32 byte result, stored as a PHC string. At most 2 hashes run at the same time.
- **Tries.** 5 wrong passwords for one person in 15 minutes lock the login for 15 minutes. More than 20 wrong passwords a minute across the listener answers `rate`. The message is always the same. A hash is computed even for a name that does not exist, so the time does not tell.
- **Session.** 256 random bits, kept on the server. The cookie is `__Host-swh_session` with `Secure`, `HttpOnly`, `SameSite=Strict` and `Path=/`. Idle for 30 minutes ends it, and so do 12 hours in all. An Admin may choose shorter times for everybody: 5 to 30 minutes, and 1 to 12 hours. Longer ones do not exist. A new choice holds for the sessions that are open, from their next request.
- **Looking again.** A page that looks again by itself is no use of the session, and does not lengthen it. Horizon knows it by the request: a `GET` with `Cache-Control: max-age=0` and without `Sec-Fetch-User: ?1`. A page that somebody loads again by hand looks the same in some browsers, and then it does not count either.
- **Bound to the certificate.** A session belongs to the serial and the fingerprint of the certificate that opened it. Every request must come in on the same certificate, or the session is cleared. The person's role and state are read again on every request.
- **CSRF.** Every form carries a token tied to the session, and a request without it is refused. There is no script.

## 8. Roles

A role limits Horizon. What a person may sign is decided by each node's policy (C3).

| What a role may do | Admin | Operator | Viewer | Auditor |
|---|---|---|---|---|
| See apps, servers and monitoring | yes | yes | yes | no |
| Propose changes, and submit a signature (C8) | yes | yes | no | no |
| Click (C2 9.2), for apps and for Docker | yes | yes | no | no |
| Read the audit log and reports | yes | yes | yes | yes |
| Read an app's logs (C8) | yes | yes | no | no |
| Add and revoke people | yes | no | no | no |
| Change Horizon settings | yes | no | no | no |
| See StarWalk CA (C11) | yes | no | no | yes |
| Ask a CA for certificates (C12) | yes | yes | no | no |

The rows for logs and for signing hold for Docker's containers too. What a person may ask of a CA is decided by the CA's own list, and Horizon's role comes on top.

Custom roles with project scopes come in a later phase.

## 9. Renewal

- **A person.** When their certificate has 60 days or fewer left, the page shown after sign in offers a new package. One click makes it, with a new key and a new passphrase, as in setup. The person downloads it and imports it. The old certificate keeps working until it ends. When the person first signs in with the new one, the old serial goes on the denylist with the reason `replaced`.

  A browser cannot install a certificate by itself, so this step cannot be made silent. The screens say "renews itself". The wording will follow this contract. A person who does not sign in for the last 60 days and lets the certificate end is locked out. An admin makes a new package for them (section 6), or root runs `swh recover` (section 11).
- **The two listeners' certificates.** The issuer renews them by itself. It checks every hour, and at 30 days left it writes a new pair into `issued/web/` and `issued/agent/`, as a new file and a rename. Each listener looks for a newer pair every minute and uses it for new connections, with no restart.
- **A node.** Over its session (C5 9).

## 10. Cutting access off: the denylist

Format name `starwalk-denylist`, version 1. At most 300 entries, six lines each, so that it stays inside the 2048 lines of C1. When it is full, the issuer first drops the entries that are old enough, as below, and if it is still full it refuses a new revocation as `denylist_full`. `swh doctor` warns at 250 entries. Only the issuer writes it. The web process and the agent listener read it.

| Key | Type | Rule |
|---|---|---|
| `updated` | `time` | When the file was last written |

Then one `[serial <serial>]` section for each entry. The serial is 32 lowercase hex characters, as in section 4.

| Key | Type | Rule |
|---|---|---|
| `kind` | `code` | `person` or `node` |
| `who` | `name` | The person or the node |
| `time` | `time` | When it was added |
| `reason` | `code` | `revoked`, `replaced`, `lost`, `left` or `recovered` |

A node has at most two certificates that open anything: the newest, and the one that asked for it. The issuer puts any other that it had on record on the denylist, as `replaced`, when it makes a new one. One that has ended is left out, so a renewal in time adds nothing to the list.

```
format = starwalk-denylist
version = 1
updated = 1797603000

[serial 3c7e9a1f5b2d48e0a6c1d9f4b7e2a053]
kind = person
who = admin-old
time = 1797000000
reason = revoked

[serial 9d4b1e7a0c3f52b8e6a1d7c4f0b93a2e]
kind = node
who = app-2
time = 1797500000
reason = replaced
```

While the denylist is missing or damaged, every serial counts as listed.

**Where and how fast.** The web process checks it on every request, and reloads it within 5 seconds of a change. A revoked person's sessions are deleted at once. The agent listener checks it after the handshake and every 60 seconds on open sessions, and ends a revoked node's session with `BYE` and `denied`. An entry is dropped when its `time` is more than 366 days (a person) or 91 days (a node) old, which is always after the certificate ended, because the issuer keeps no end dates (C10 8).

Revoking a person here cuts their access to Horizon. It does not take their signing key out of any node's policy. That needs a policy bundle from the owner (C4). The Add person and People screens say so.

## 11. Recovery

Only root on the Horizon host can recover access. The web never offers it.

`swh recover <person>` asks the issuer, over a socket only root can open, for a new package for that person. The old serial goes on the denylist with the reason `recovered`. The command records the new serial for the person, writes the package to a file with mode 0600 that it names, and prints the passphrase on the terminal, once. The person's state and password are not changed, so it works for the only admin as well. For a password that is lost too, root runs `swh recover <person> --reset-password`, which also makes the person `pending` with a new code, printed once.

## 12. What the issuer does

| Operation | Called by | Input | Output | Limit |
|---|---|---|---|---|
| `init` | The setup program, at step 5 | The organisation, the address | Both CAs, and the first certificates of the two listeners | Repeatable until setup finishes. It replaces everything made before, and refuses after |
| `server-certs` | The issuer's own timer, and `swh` | The address from the config | New certificates for the two listeners | |
| `issue-person` | The web process (for an Admin, or at renewal), the setup program, `swh recover` | A person's name | A package in memory, a passphrase, a serial and the SHA-256 of the certificate | 10 an hour |
| `issue-node` | The web process (enrolment, C8 6), the agent listener (`RENEW`, C5 9), `swh enrol-local` | A node name, a public key | A certificate in PEM, a serial. The issuer records the serial for that node name (C10 8) | 60 an hour. A renewal at the earliest after 30 days, and one a day for each node (C5 9) |
| `revoke` | The web process (for an Admin, for a person or a node), `swh` | `kind`, `who`, a reason, and a serial for a person | The denylist is updated. For a node the issuer uses its own record of the serials it issued for that name (C10 8) | |
| `export-keys` | `swh`, on `issuer-root.sock` only | A reason: `seal` or `backup` | Both CA keys, as PKCS#8 | `seal`: once for each `init`, and refused after that. `backup`: any time after setup has finished |

Three sockets under `/run/starwalk/`: `issuer.sock` (group `swh-issuer-clients`, which `swh-web` and `swh-agent` are in), `issuer-setup.sock` (exists only while setup runs, owned by `swh-setup`), and `issuer-root.sock` (root only). Who may ask for what is decided by the caller's user, which the issuer reads from the socket (C10 8).

When a person who is `pending` is given a new package, the earlier one is void at once (reason `replaced`). When a person is `active`, a new package is a renewal (section 9) or a replacement (section 6).

A taken web process can ask the issuer for a person certificate for any name. Horizon accepts a certificate only if its serial and its SHA-256 are recorded for that person, so the process that asks is the process that records. That is authority over Horizon. Over a server it is the clicks, within the limits of C2 9.4, and nothing more.

## 13. Open points

1. **Person certificates last 365 days, not 90, and renewal is a download and an import.** My earlier proposal said 90 days "renewed from inside the dashboard". A browser cannot install a certificate, so that cannot be silent. With 90 days a self hoster would do this four times a year, and one who forgets is locked out and needs root. The password and the denylist cover a stolen certificate. My view: 365 days, offered at 60 days left. The screens say 90 days in several places.
2. **The package profile is 3DES with a SHA-1 MAC.** It is the only one macOS accepted. A 64 bit random passphrase carries the protection. Windows, Linux and Firefox are untested. If one refuses it, a second profile is added.
3. **The name constraints fix Horizon's address.** A new address needs a new CA and new packages for everyone, and version 1 has no command for it. The Setup 3 screen says "Change it later: In settings", which is not true. My view: keep the constraints and change the screen. Only OpenSSL, LibreSSL and macOS were tested.
4. **argon2id is outside the one crypto library.** aws-lc-rs has no argon2. `CLAUDE.md` says one crypto library. The choice is the `argon2` crate as a written exception, or PBKDF2 from aws-lc-rs with 600000 iterations of SHA-256, which is weaker against graphics cards. The screens say argon2id. My view: the exception. Rohan's call.
5. **A person's key is made on Horizon.** This departs from "keys are made where they are used", and it was Rohan's idea that setup hands over the key. A certificate alone opens nothing.
6. **The word list.** A list of 7776 words is needed. The EFF long list is a candidate and needs a credit. Phase 1 chooses.
7. **The People screen has no row actions.** New package, reset password and revoke are not drawn. They need a screen before phase 1 builds them.
8. **The passphrase sample on the screens is shorter than 5 words.**

## 14. Tests and fuzz targets

- `denylist_parse`: arbitrary bytes into the denylist parser. Fuzz.
- `cert_read`: arbitrary bytes into the small reader that takes the serial and the name from a client certificate, in the web process and the agent listener. Fuzz.
- `person_parse`: arbitrary bytes into the first person parser (C9 8). Fuzz.
- `profiles`: every certificate kind has exactly the fields of section 4 and no others. A person certificate does not verify as a server, a node certificate does not verify under the access CA, a certificate for any name but the address is refused under the access CA's constraints, for every kind of name in 3.1.
- `package`: a made package imports with `security import` on macOS and with OpenSSL, and a wrong passphrase fails. Windows and Firefox as soon as someone can run them.
- `package_parse`: arbitrary bytes into the package reader of `sw`. Fuzz.
- `package_refusals`: each refusal of section 5 (size, iterations, salt, counts, no MAC, other algorithms, trailing bytes, a wrong passphrase, a changed byte), the passphrase forms that must fail, and an empty passphrase.
- `activation`: a wrong code, a code on another person's certificate, an old code, a sixth try, a reused code.
- `login`: wrong password, a locked person, an unknown name (the same time and the same message), a password on the common list, a session on a different certificate, a session after revocation, a missing CSRF token.
- `serials`: a certificate the CA signed but the web process never recorded, a recorded serial of a revoked person, a serial on the denylist, a certificate the CA signed that copies a recorded serial but is another certificate (refused by its digest), and each bad serial form of section 4 in the reader.
- `denylist_timing`: a revoked person is cut off within 5 seconds, a revoked node within 60.
- `renewal`: the old serial is listed after the first sign in with the new one.
- `recover`: root can, nobody else can, and the old serial is listed.
- `export_keys`: a second `seal` for one `init` is refused, `backup` before setup has finished is refused, and any socket but the root socket is refused.
- `listener_renew`: a listener pair is replaced at 30 days left, and a listener uses it for new connections with no restart.
- `denylist_full`: 300 entries, expired entries dropped first, then a refusal.

With revision 23: the test `roles` of C8 covers the new row, every role, allowed and refused.

With revision 24. Each name is a test that must exist before the part it names is done:

- `looking_again_is_no_use`: a session with nothing but such requests ends in time, and one with a press in between does not.
- `shorter_sessions_hold_at_once`: and a longer one is refused.

## 15. What an attacker gets

| If this happens | They get |
|---|---|
| A client with no certificate | A failed handshake. No page |
| A stolen package and its passphrase | A person's certificate and key. A login page, and no more: they still need the password |
| A stolen package without the passphrase | An encrypted file. 64 bits of passphrase stand between them and the key |
| A stolen password | Nothing: there is no certificate to reach the login with |
| A certificate and the password | The person's view, proposals and clicks, until they are revoked. Nothing new on a server: signing needs a hardware key |
| A guessed activation code | 5 tries out of 40 bits, and only on that person's certificate |
| An old certificate after renewal | Nothing after the new one is first used: the old serial is on the denylist |
| A leaked access CA key | A certificate for Horizon's own address only, in systems that enforce name constraints (3.1). Not for any other website. Horizon itself refuses a certificate it never issued: it compares the serial and the SHA-256 of the whole certificate with what it recorded |
| A leaked access CA root file | Nothing. It is public |
| A leaked agent CA key | A node certificate the agent listener would accept at the handshake. It is a node that no one enrolled, so its reports are not signed by any pinned key (C6) and it can act on nothing |
| A taken web process | Horizon: sessions, the database, and the power to ask the issuer for person certificates. On the servers, the clicks (C2 12). Nothing new there: it has no signing key, and no key to a node |
| A taken host, root included | Both CA keys, so any person's or node's certificate, and the whole of Horizon, with the clicks (C2 12). No approval or bundle can be signed, and no report forged (C2, C4, C6) |
| A person who leaves and is only revoked here | No Horizon access. Their hardware key still signs for any node whose policy lists it, until the owner removes it with a bundle |
| A browser that does not mark a page that looks again | A session that stays open as long as that page does, and 12 hours at most |
| A program that marks every request as looking again | Its own session ends in time |
| A taken Horizon that ignores the shorter session | A longer session. What an app may do is decided on the server |
| A flood of login attempts | `rate` and a lock on the person, after a handshake only a valid certificate can finish |
