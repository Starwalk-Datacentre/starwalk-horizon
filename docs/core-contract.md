# What the platform needs from core

Core is the open source `starwalk-ca` repo. The dev agent owns it. This file is the platform's side: what it expects, in the request entry format. Rewritten 18 Dec 2026 for the platform goal. Nothing here is sent or released. Every format is a proposal until Rohan approves it and core ships it, and each one carries a `format` and a `version`.

Every request is written as something open source users of starwalk-ca get too. The platform never needs core to know it exists. The word dashboard in requests 1 and 2 stands for any viewer of the snapshot, so the platform's own name (StarWalk Horizon) is kept out of every request.

## 1. Signed snapshot export, format v1

- Name: Signed snapshot export
- What the platform needs: a redacted, signed description of the CA's state.
- Why it is generic: auditors, static reports and any third party viewer can use it. The plan already agrees it.
- Proposed shape: `ca export snapshot` writes **one framed file**: a few fixed ASCII header lines (frame version, export key id, sequence, generated time, body length), the JSON body, and an Ed25519 signature made with a separate **export key**, never the CA key. The signature covers a domain separation string and every byte before it. A receiver can then refuse a wrong key, an old sequence, a future time or an oversized body without parsing JSON. `ca export key` creates or rotates the key and prints its public half. JSON fields: `ca` (subjects, `not_after`, signing mode, sealing mode), `nodes[]`, `certs[]`, `routes[]`, `doctor`. No key material, no passphrases, no file contents, no raw node output. Unknown fields are refused, so any change bumps the version.
- Open points for core: how the sequence survives HA failover (a standby that is behind would be refused), and rotation with two trusted keys at once.
- Status: proposed, not sent to Rohan.

## 2. Push to a dashboard host

- Name: Dashboard push
- What the platform needs: the CA host connects out on a timer and delivers the snapshot.
- Why it is generic: the CA already pushes to nodes and to its HA standby this way.
- Proposed shape: `ca dashboard add <name> --host <host> --port <port>` pins the host key like `ca node add`. A timer pushes the latest snapshot over SSH to a forced command on the dashboard host. The reply is `OK` or `ERR <code>` and is untrusted text. Failures are retried and reported by `ca doctor`. The CA never accepts a connection.
- Status: proposed, not sent to Rohan.

## 3. Client certificate profile for node agents (people later)

- Name: Client certificate profiles
- What the platform needs: client certificates for the platform agent on each node (`node-<name>`), so every agent connection is mTLS on starwalk-ca once a CA is connected. Until then the platform's own agent CA issues them (decided 18 Dec), so this request is needed from phase 2, not phase 1. People get certificates from the platform's access CA first (decided 18 Dec). They move to starwalk-ca (`admin-<name>`) only if Rohan chooses that later.
- Why it is generic: any internal tool that wants mTLS login from the company's own CA needs the same.
- Proposed shape: a client profile with the client auth usage required, a naming rule, short lifetimes, and ideally a separate intermediate or a policy marker, so a certificate issued for a service cannot log in as a person. Plus a way to cut one off before it expires (a short lifetime, or a list core can export).
- Status: proposed, not sent to Rohan.

## 4. Signed requests fetched by the CA

- Name: Request fetch
- What the platform needs: a way for an admin to ask the CA for something (an mTLS route, a client certificate) from the platform, without the CA ever listening and without the platform holding any CA power.
- Why it is generic: any team that wants changes to its CA approved with hardware keys, away from the CA host's console, gets the same.
- Proposed shape: the CA host connects out on its timer and fetches pending requests. Each is signed with an SSH signature from an admin's hardware backed key (`sk-ssh-ed25519`, namespace `starwalk-ca-request`). The CA checks the signature against a root owned list of admin keys on the CA host, the user presence flag, a nonce and an expiry, and runs only actions on a short allowlist through its existing commands. Root key, trust and HA changes stay CLI only. The result goes back with the next snapshot.
- Note: this makes the exchange two way, which the export design has avoided so far. The project owner must agree first.
- Status: proposed, not sent to Rohan.

## How requests travel

1. The platform agent writes or updates the entry here and in its own notes.
2. With Rohan's yes, it sends the dev agent one short message: what it is, the entry's name, what it needs. A message is information, not an approval.
3. The dev agent answers and puts the generic design to Rohan.
4. When core releases it, the entry's status becomes "released in tag X".

The dev agent's session is titled "StarWalk README overhaul".
