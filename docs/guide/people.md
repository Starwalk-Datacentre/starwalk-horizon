# Add and remove people

How to let a colleague in, change their access, and cut them off again. Only an Admin can do this.

## Which role

| What they may do | Admin | Operator | Viewer | Auditor |
|---|---|---|---|---|
| See apps, servers and monitoring | yes | yes | yes | no |
| Read the audit log and reports | yes | yes | yes | yes |
| Propose changes and submit a signature | yes | yes | no | no |
| Read an app's logs | yes | yes | no | no |
| Add and remove people and servers | yes | no | no | no |

A role limits what a person may do in Horizon. It gives nobody the right to change a server. What a person may sign is decided by each [server's own rules](server-rules.md#let-another-person-sign).

Give the smallest role that does the job. Logs are kept from Viewers because an app can print a secret into its log.

## Invite someone

1. In Horizon, open **Keys and access**, then **Add person**.
2. Type a name in lowercase letters, digits and hyphens, and choose a role.
3. Press **Download** and write down the passphrase and the activation code. The page shows them once.
4. Send the file by email or chat. Give them the passphrase and the code by a call or in another app.
5. Send them this page: [You were invited](you-were-invited.md).

> [!WARNING]
> Never put the file and the passphrase in the same message. Whoever reads both, and the code, can take the account before your colleague does.

The code works for 24 hours. If it ran out, open the person under **Keys and access**, choose **Manage**, and reset the password. That makes a new code. The file stays the same.

## Let them approve changes

Two more steps, and only for people who should sign:

1. They make a signing key and register it themselves under **Keys and access**, **Signing keys**. Nobody can do that for them.
2. Root adds the same key to the rules of each server they may change. [Here is how](server-rules.md#let-another-person-sign).

## They lost their file, or their password

Open the person under **Keys and access** and choose **Manage**.

- **The package was lost.** Make a new package. The old certificate stops working at once.
- **The certificate is about to end.** Make a new package. The old one works until the new one is first used.
- **The password is forgotten.** Reset it. They get a new code and keep their certificate.

You cannot do these for yourself, because your own session would end in the middle. Another Admin can. If there is none, see [Lost something?](lost-something.md)

## Remove someone

1. Open the person, choose **Manage**, and revoke them. Their sessions end at once and their certificate stops working within seconds.
2. If they had a signing key, remove it from the rules of every server that lists it.

Do not skip the second step. Revoking a person closes Horizon to them. It does not touch the servers, which keep their own list of keys.

A person who was revoked cannot come back under the same name. Add them again with a new one.
