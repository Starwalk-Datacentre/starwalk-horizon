# Why was my change refused?

Every reason a server can give, in plain words, and what to do about it.

The proposal's page shows the reason and its code. The server has the last word, so the fix is often in [its own rules](server-rules.md). A refused proposal is over. Fix the cause, then propose again. If only a signature is missing, the same proposal can still be signed.

## The signature

| Code | What it means | What to do |
|---|---|---|
| `not_enough_signers` | Too few signatures counted | Someone else runs `sw approve` with the same code |
| `unknown_signer` | The key is not in the server's rules | Root [adds the person](server-rules.md#let-another-person-sign), or sign with a key that is there |
| `key_type_denied` | The key is an ordinary SSH key, and this server takes security keys only | Sign with a security key, or [allow software keys](without-a-security-key.md) on a trial server |
| `touch_required` | The key signed without a touch | Make a key without the option `no-touch-required` |
| `verify_required` | This environment wants a PIN or a fingerprint with the touch | Make a key with `ssh-keygen -t ed25519-sk -O verify-required` |
| `scope_denied` | This person may not do this to this app | Someone who may signs, or root widens the person's `apps` or `actions` |
| `bad_signature` | A signature does not fit the proposal | Sign again. If it happens again, [tell us](https://github.com/Starwalk-Datacentre/starwalk-horizon/issues) |

## The rules

| Code | What it means | What to do |
|---|---|---|
| `policy_denied` | The registry, the memory, the CPU or the number of apps is not allowed | Ask for less, or root [changes the rules](server-rules.md#recipes) |
| `unknown_environment` | The server has no such environment | Choose one that its rules name |
| `wrong_environment` | The app belongs to another environment on this server | Propose it in the environment it has |
| `wrong_node` | The proposal, or the rules sent to it, are for another server | Propose it for the right one |

## Time and order

| Code | What it means | What to do |
|---|---|---|
| `expired` | It ran out before the server read it | Propose and approve it again |
| `not_yet`, `clock` | The clocks disagree, or the server's is not in step | On both machines, run `sudo timedatectl set-ntp true` |
| `old_generation` | A newer version of this app was applied already | Propose it again |
| `generation_gap` | The version number jumped too far | Propose it again. If it stays, [tell us](https://github.com/Starwalk-Datacentre/starwalk-horizon/issues) |
| `replayed` | The server has seen this proposal before | Look at the app. It probably runs |
| `state_lost` | The server lost its records, and refuses everything until all old approvals have run out | Wait an hour, or as long as `max_validity` says, and propose again |

## The proposal itself

| Code | What it means | What to do |
|---|---|---|
| `bad_format` | The server could not read it, or a value is outside its rules. A lifetime longer than the server allows is the common one | Choose **In 1 hour**, or [allow more time](server-rules.md#give-people-more-time-to-approve) |
| `bad_version` | The server's software is of another version than Horizon's | Use the same release for both |
| `too_large` | It is bigger than a server reads | [Tell us](https://github.com/Starwalk-Datacentre/starwalk-horizon/issues), because this should not happen |

## It tried, and it did not work

| Code | What it means | What to do |
|---|---|---|
| `health_failed` | The new version stopped, or did not pass its check. The old one is running | [Check that your app fits](your-own-app.md#1-check-that-your-app-fits). Check the port, the path and the wait |
| `start_failed` | The new version could not be started. The old one is running | Another program may hold the app's port. `sudo ss -ltnp` on the server shows it |
| `pull_failed` | The image could not be downloaded | Is it public? Is the digest complete? Does the server reach the registry? |
| `digest_mismatch` | The registry gave another image than you signed | Do not use it. Find out what changed at the registry |
| `interrupted` | The server stopped in the middle | Look at what runs, and propose again if needed |
| `internal` | Something broke on the server itself | Look at `sudo journalctl -u starwalk-node-priv -n 20` there, and [tell us](https://github.com/Starwalk-Datacentre/starwalk-horizon/issues) |

## Rules sent with an owner key

`sw receipts` shows these for [a bundle](rules-for-many-servers.md).

| Code | What it means | What to do |
|---|---|---|
| `old_version` | The server has this version or a newer one | Raise `policy_version` and sign again |
| `power_widened` | It switches a `power_` setting on | Only root on the server can do that |
