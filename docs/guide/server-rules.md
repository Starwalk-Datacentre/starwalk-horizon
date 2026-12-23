# Server rules

What a server allows, and ready recipes to change it.

Every server has its own rules: who may sign, for which apps, from which registries, with how much memory. They are in one file, `/etc/starwalk-node/policy`, that only root on that server can change. Horizon can show them. It cannot change them.

## The file

This is what a new server starts with:

```ini
format = starwalk-policy
version = 1
policy_version = 1
applies_to = app-1
max_validity = 3600
registries = docker.io
memory_mb_per_app = 512
apps_max = 20
power_config = no
power_self_update = no
power_software_keys = no

[environment production]
signers = 1

[environment staging]
signers = 1

[signer admin-ops]
key_1 = sk-ssh-ed25519@openssh.com AAAA...
apps = *
actions = deploy,remove
```

| Setting | What it does |
|---|---|
| `policy_version` | A number for you. Raise it when you change something, and the receipts show which rules were in force |
| `applies_to` | The server's own name |
| `max_validity` | The longest a proposal may live, in seconds, from 60 to 86400 |
| `registries` | Where images may come from |
| `memory_mb_per_app` | The most memory for one app, from 16 to 65536 |
| `cpu_millis_per_app` | The most CPU for one app. 1000 is one core. Not there means no limit |
| `apps_max` | The most apps on this server, up to 200 |
| `app_ports_first`, `app_ports_last` | The ports that apps get, 20000 to 20999 if they are not there |
| `power_config`, `power_self_update` | Must be `no` in this version |
| `power_software_keys` | `yes` lets people sign with an ordinary SSH key. [What you give up](without-a-security-key.md) |
| `[environment NAME]` | `signers` is how many people must sign, from 1 to 8. `verify_required = yes` also asks for a PIN or a fingerprint with the touch |
| `[app NAME]` | Optional. `environment = NAME` ties an app to an environment |
| `[signer NAME]` | A person: their key in `key_1`, up to three more in `key_2`, `key_3` and `key_4`, the `apps` they may sign for, and the `actions` |

## Change the file

1. **On the server**, keep a copy and open the file:

   ```sh
   sudo cp /etc/starwalk-node/policy /root/policy.before
   sudo nano /etc/starwalk-node/policy
   ```

2. Change it. The form is strict:
   - Lists have no spaces and are in alphabetical order: `docker.io,ghcr.io`.
   - There are no comments, and never two empty lines in a row.
   - A key has no name or comment behind it.
   - Settings and sections stay in the order shown above. Sections of one kind are in alphabetical order.
3. [Check that the new rules count](#check-that-the-new-rules-count).

## Check that the new rules count

**On the server**:

```sh
sudo /usr/lib/starwalk-node/starwalk-node-priv reload | grep digest
sudo sha256sum /etc/starwalk-node/policy
```

**You should see** the same long code twice. The new rules are in force.

If the two codes differ, the file has a mistake. The server keeps working with the rules from before. This release says "changed" even then, which is why you compare the codes. The server's page in Horizon also shows "Its policy file is not valid". Look for a space in a list, a wrong order or a comment behind a key. To start over, copy `/root/policy.before` back and reload.

If the first command prints nothing, the file is the same as before.

## Recipes

Each one is a change to the file. Then check it, as above.

### Allow another registry

```ini
registries = docker.io,ghcr.io
```

In alphabetical order, with no spaces. Only public images work in this version.

### Give apps more memory

```ini
memory_mb_per_app = 2048
```

### Give people more time to approve

```ini
max_validity = 86400
```

That is one day, and the most there is. The longer an approval lives, the longer someone who takes over Horizon can hold it back and use it late.

### Ask for two approvals

```ini
[environment production]
signers = 2
```

Two different people must then sign for production. Add the second person first, or nobody can deploy there.

### Let another person sign

They [make a key](signing-keys.md#make-a-key), register it in Horizon and send you the line from their `.pub` file. Check with them, by a call, that it is theirs. Then add a section, in alphabetical order among the signers:

```ini
[signer dev-ops]
key_1 = sk-ssh-ed25519@openssh.com AAAA...
apps = shop,shop-worker
actions = deploy
```

The name is their username in Horizon. Leave out the comment at the end of their line. This person may deploy two apps and remove nothing. `apps = *` means every app.

### Add a second key for a person

```ini
[signer admin-ops]
key_1 = sk-ssh-ed25519@openssh.com AAAA...
key_2 = sk-ssh-ed25519@openssh.com AAAA...
apps = *
actions = deploy,remove
```

### Take someone's right to sign away

Delete their whole `[signer NAME]` section. Do this on every server that lists them.

Many servers? [Change them all at once](rules-for-many-servers.md) with an owner key.
