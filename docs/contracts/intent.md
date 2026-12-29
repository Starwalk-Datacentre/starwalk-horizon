# C2 Intent

Status: **frozen.** Written by the platform agent, 18 Dec 2026. Batch A approved by Rohan, 18 Dec 2026: asked "Do you approve batch A?", he answered "Approve it". A change starts here, as a dated revision. Revision 4 of 19 Dec 2026 (batch D) was approved by Rohan on 19 Dec 2026: asked "Approve batch D?", he answered "Approve it". Revision 5 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 5, as proposed, to the contracts?", he answered "Approve it". Revision 12 of 22 Dec 2026 was approved by Rohan on 22 Dec 2026: asked "Apply contract revision 12 to the frozen contracts?", he answered "Apply it (Recommended)". Revision 23 of 24 Dec 2026 was approved by Rohan on 24 Dec 2026: asked "Do you approve contracts revision 23, points A to J?", he answered "Approve it". Revision 25 of 25 Dec 2026 was approved by Rohan on 25 Dec 2026: asked "Do you approve contracts revision 25, points A, B and C?", he answered "Approve all three". Revision 29 of 27 Dec 2026, points A, B, C, D, G and H, was approved by Rohan on 27 Dec 2026: asked "Release 0.1.2 now, including the six small contract changes it needs?", he answered "Yes, release it". Revision 31 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Do you approve C12 with my view on the six choices, and C11 changes A to C?", he answered "Approve all". Revision 32 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Do you approve contracts revision 32, points A to F?", he answered "Approve A to F". Revision 33 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Do you approve contracts revision 33, point A?", he answered "Approve A". See `conventions.md` section 11.

**Revision 23 is approved and not built yet.** This text is what gets built next. What release 0.1.0 does, with version 1 of the format, is in [this file at the tag `v0.1.0`](https://github.com/Starwalk-Datacentre/starwalk-horizon/blob/v0.1.0/docs/contracts/intent.md).

Uses the rules in `conventions.md` (C1). Section numbers like "C1 6.4" point there.

## 1. Purpose

An **approval** says what an app is and what it may do on one node. People sign it with their keys, once. It is the only way anything new that can run code or touch data gets onto a node. Inside it, a **click** is enough for a fixed list of daily actions. A click carries a verb and a name and nothing else (section 9). Horizon can carry an approval and say a click. Only people with their keys can approve, and only the node decides whether to act.

People see the word approval. The format keeps the name it has, `starwalk-intent`, now in version 2.

1. A person pastes a file, a `docker run` line or a name into StarWalk's window on their own computer. A part of `sw` that has no keys and no network turns the file into the lines of an approval (C8 5.4).
2. The window asks the server for what it needs to know: which version that is, its ports, its data folders. The server asks the registry and signs its answer (C5 5, C6 7.2).
3. The window says in plain words what is new (section 7). The person touches their key. The approval goes to Horizon, and from there to the server.
4. The server checks everything again (section 5), and does it.
5. From then on a click is enough for the daily actions. It carries a verb and a name (section 9).
6. The server looks for new versions by itself, waits, and updates on a click or at night (3.8, 9.5).

This contract fixes what an approval contains, how it is signed and counted, how a node refuses a replay, what the signer sees before signing, and what a click may do.

## 2. Who writes it and who reads it

| Who | Does |
|---|---|
| `sw` on the person's computer | Writes the approval, in canonical form, from what the person pasted or typed. Says in plain words what it allows, shows it in full, and signs it with the person's key. For a second person it fetches the approval and checks it with the same strict parser |
| Horizon | Keeps the approval and its signatures, and carries them. Makes the clicks. It writes no approval (C8 5) |
| The node agent (`starwalk-node`) | Carries approvals, their files, signatures and clicks from Horizon to the helper. It may refuse early on size. It decides nothing |
| The node's helper (`starwalk-node-priv`) | Verifies, parses, checks against policy and state, and acts. It is the only program on the node that decides |

The helper verifies on its own and does not trust the agent. The agent is the program that faces the network. If it is taken over, it still cannot make the helper accept an approval that the policy does not allow. It can say clicks, as a taken Horizon can.

Approvals and clicks cover changes. Reads and routine requests are neither. They travel in the agent protocol (C5) and need no signature.

## 3. Format

Format name `starwalk-intent`, version 2. At most 131072 bytes, 4096 lines, and 16640 bytes a line. At most 64 of each: containers, data folders, lent folders, files, and ports of the app. All files of an app together are at most 524288 bytes. An approval is for one node, and for one app on it. Only `start`, `stop` and `restart` of a container in Docker, and `unlock`, name no app. After the keys at the top the sections stand in the order `container`, `data`, `file`, `lent`, each sorted by name.

The keys at the top, in this order:

| Key | Type | In | Rule |
|---|---|---|---|
| `id` | `id` | all | Random, fresh for each approval. Its first 8 characters are the short reference people type |
| `node` | `name` | all | The only node that may act on it |
| `app` | `name` | all, except with `docker` and in `unlock` | The app. A first `deploy` for a new name creates it |
| `docker` | `dockerid` | `start`, `stop`, `restart` | A container in Docker, instead of an app |
| `environment` | `name` | all but `unlock` | The environment the app belongs to. The policy decides how many signers it needs. For a container in Docker it is the one that the policy's `docker` names (C3) |
| `generation` | `uint` | with `app` | At least 1. Must be higher than the highest the node has accepted for this app, and at most 1000 higher |
| `base` | `digest` | with `app` | The approval in force (3.1). Absent when the server has none of version 2 for this app |
| `created` | `time` | all | When it was made |
| `expires` | `time` | all | After `created`, at most 86400 seconds after it, and within the policy's `max_validity` |
| `proposer` | `name` | all | The person who asked. For display. It carries no authority |
| `action` | `name` | all | 3.1 |
| `reason` | `text` | all, optional | Why, in a line, for the people who sign |
| `wait_days` | 0 to 30 | `deploy` | How long a new version waits |
| `updates` | `touch`, `show` or `self` | `deploy` | Only with a touch. The page offers it and a click takes it. By itself at night |
| `page` | `<container> <port>` | `deploy`, optional | The port that a browser opens |
| `open` | `home` | `deploy`, optional | Computers in the same network as the server can open the page (C9 9.4). Only with `page`. Without it the page opens on the server only. Added in revision 32 |
| `memory_mb`, `cpu_millis` | `uint` from 1 | `deploy`, optional | A limit for the whole app. None by default |
| `left_out` | `text`, repeated, given | `deploy` | What the person's file says and this app does not get. It has no effect. At most 64 |
| `data` | `keep` or `delete` | `remove` | |
| `copy` | `time` | `restore` | Which copy |
| `take` | `<container> <tag> <digest>`, repeated, sorted | `update`, optional | Exactly these, now |
| `lock` | `time` | `unlock` | The time of the lock that it ends |

A key that the action does not name is `bad_format`.

### 3.1 What the actions do

| Action | Needs in C3 | What it does |
|---|---|---|
| `deploy` | `deploy` | The app becomes what the text says. The text is the whole app each time, also for a small change |
| `update`, `undo`, `backup`, `start`, `stop`, `restart` | `deploy` | The same as the click (9.2), where a click is not allowed or not wanted. `update` with `take` ignores the waiting time, and takes a version that failed before |
| `restore` | `remove` | Puts back the data of one copy, with the approval and the versions of that time (3.11) |
| `remove` | `remove` | Ends the app. `keep` leaves its data on the server, `delete` deletes it with all copies |
| `move-back` | `remove` | Ends the app, keeps its data, and starts Docker's copy again (3.12) |
| `unlock` | `deploy` for `apps = *` | Ends the lock (9.6) |

A container in Docker has no app name. An action on one needs a signer with `apps = *`, as `unlock` does.

**The approval in force** is the text of the last `deploy` that was carried out, or the one that a `restore` brought back. A `deploy` that failed changes nothing about it. An app of 0.1.0 has none: it takes `deploy`, `remove`, `start`, `stop` and `restart`, without `base`.

**How many people.** `start`, `stop`, `restart`, `undo`, `backup`, and `update` without `take` need one, also where `signers` is higher: they add nothing that was not allowed. `deploy`, `restore`, `remove`, `move-back` and `update` with `take` need as many as `signers` says. `unlock` needs as many as the highest `signers` among the environments that take clicks. Root can end a lock too.

**An app without data** (3.9) changes in these steps, the same for a first `deploy` and for a new version:

1. **The ports.** Each `port` is published on `127.0.0.1` only, on one host port that stays the app's own for its whole life. The helper chooses it from the policy's range (C3 `app_ports_first` to `app_ports_last`) at the first `deploy` that names the port, keeps it in its state (C10) and reports it (C6). Nothing is published on any other address.
2. **The first check.** The helper has the images fetched and checks that what it got has the digest. It starts the new containers beside the old ones, in a network of their own and on ports for the moment from the same range, and waits until they are healthy (3.10). If they do not get healthy, it removes them, leaves the old ones running and reports `rolled_back`. Nothing has changed.
3. **The switch.** If the check passes, the old containers stop and the new ones start on the app's own ports. Two versions cannot hold one port, so the app is down while the new version starts. The first check has just shown how long that takes, so the gap is the app's own start time.
4. **The second check.** The helper checks the health again, now on the app's own ports. It passes only if it succeeds twice, 2 seconds apart, and nothing has restarted in between. It waits at most as long as the first check took plus 10 seconds, and never longer than `health_wait`, so that a failure is found quickly and a slow starter is not cut off. If it fails, the old containers start again on those ports, and the result is `rolled_back`.

This rollback restores what people already approved, so it needs no signature. A person reaches the app from their own computer with an SSH tunnel to its port. The app page and `sw` show the command.

**`remove`** stops the app and removes its containers, its units and its images. Its ports on the server are free again. With `delete`, its user and all its folders go too, and nothing of the app stays on the node except its record in the state and its receipts (C6). With `keep`, its data stays, and with it the user that the data belongs to.

### 3.2 Reserved

These are not in version 2, and a reader refuses them:

- `sealed`: a value that only the node can read, for passwords. What it brings must be able to stand wherever a `string` stands, and in a file.
- `signed_by`: who has to have signed an image.
- `home auto`: an address at home that the server finds by itself (3.7).
- `not_before`, a time before which an approval is not valid, and `after`, a receipt of an earlier node that must exist first, for rollouts. Nothing needs them yet, and each field is one more thing to get wrong. A rollout over many nodes is a list of approvals that Horizon releases in order. A taken Horizon can ignore the order. Every approval it releases was still signed.

### 3.3 `[container <name>]`, in this order

The name is the container's name in the app's own network.

| Key | Type | Meaning |
|---|---|---|
| `image` | `source`, required | |
| `line` | `line` | Which versions it may take. Without it there are no updates, and `digest` or `image_id` is required |
| `version` | `tag` | What people call it. Only with a digest or an id. With a `line` it is in that line |
| `digest` | `digest` | What to start with. The server runs this, and `version` is only its name. With a `line` and no digest, the version that runs now stays, so a new container needs one |
| `image_id` | `digest` | An image that no registry has. It came with a move (3.12). Then no `line` and no `digest` |
| `from_docker` | `dockerid` | The container in Docker that this one takes over from |
| `called` | `alias`, repeated, sorted | More names in the app's network |
| `hostname` | `alias` | |
| `kept_start` | `yes` | It starts with the words that Docker had (3.14). Then no `entrypoint` and no `command` |
| `entrypoint` | `string`, repeated, given | Instead of the image's. One empty line means none. Without a `command` the image's own command goes too, as in Docker |
| `command` | `string`, repeated, given | Instead of the image's. One line is one word. No shell reads it, unless the words name one |
| `user` | `who` | The user inside |
| `workdir` | `inside`, or `/` | |
| `rights` | `usual`, `none`, or a list, required | The eleven rights that Podman gives by itself, none, or some of them: `chown, dac_override, fowner, fsetid, kill, net_bind_service, setfcap, setgid, setpcap, setuid, sys_chroot`. They hold inside only |
| `access` | 3.7, repeated, sorted by the whole line | |
| `docker_of` | a container | It gets the Docker of that container |
| `network_of` | a container | It shares that one's network, names and ports |
| `port` | `<port>` or `<port>/udp`, repeated, by number | A port that the server offers on 127.0.0.1, under a number that stays the app's own for its whole life. It opens nothing to the outside (C9 9.4) |
| `health` | 3.10 | Required, except with `once` |
| `health_arg` | `string`, repeated, given | The words of the check, with `run` only |
| `health_wait` | 1 to 3600 | Seconds until it must be healthy. Absent means 300 |
| `needs` | `<container> started`, `healthy` or `done`, repeated, sorted | What must be so before it starts |
| `once` | `yes` | It runs once and ends: at `deploy`, `update`, `undo` and `restore`, not at `start` |
| `memory_mb`, `cpu_millis`, `shm_mb` | `uint` from 1 | |
| `stop_signal` | `SIG` and 1 to 10 of `A-Z0-9` | |
| `stop_wait` | 1 to 1800 | Seconds before it is ended by force. Absent means 10 |
| `init`, `read_only`, `tty`, `stdin` | `yes` | As in Docker |
| `ulimit` | `<nofile, nproc or memlock> <soft> <hard>`, repeated, sorted | Numbers, or `unlimited` |
| `sysctl` | `<name>=<numbers>`, repeated, sorted | Names that start with `net.` only: they belong to the app's own network |
| `dns` | an IPv4 address, repeated, given | |
| `setting` | `<setting>=<string>`, repeated, by name | |
| `kept` | `setting`, repeated, sorted | A setting whose value only the server knows (3.14) |
| `mount` | 3.4, repeated, by path | |
| `label` | `<name>=<string>`, repeated, by name | For programs that read labels. StarWalk gives them no meaning. The name is 1 to 128 of `A-Za-z0-9._/[]-` |
| `kept_label` | the name of a label, repeated, sorted | |

### 3.4 Folders and files

`mount` is `<what> <read or write> <path inside>`. `<what>` is `data <name>`, `lent <name>`, `file <name>`, `memory <MB>`, which is a folder in memory, or `certificate <name>` (3.15). With `memory 0` it has no number of its own. No two mounts of a container have the same path.

| Section | Keys, in this order | Meaning |
|---|---|---|
| `[data <name>]` | `copy` (`yes` or `no`, required), `from_docker` (`string`) | A folder of the app's own. `copy` says whether it is copied before a new version starts. `from_docker` is the volume or folder that it takes over in a move |
| `[file <name>]` | `digest`, `bytes`, `exec` (`yes`, optional) | One file. What is in it travels beside the text (3.13) |
| `[lent <name>]` | `path` (`folder`), `user` (`<number>:<number>`) | A folder of the server. `user` is the user and the group that the app works as inside. What belongs to the folder's owner on the disk belongs to them inside, and what they make belongs to the owner on the disk (C9 9.6) |

An empty data folder takes over what the image has at that place, as in Docker. When an image declares a folder that the person's file forgot, `sw` adds a data folder for it, so that nothing gets lost with the next update.

### 3.5 What must fit together

Else `bad_format`: a name that is used and not there, or there and mounted nowhere. A circle in `needs`. `done` for a container without `once`, or another word for one with it. `docker_of` for a container without the access `docker`. `page` with a port that the container does not have. The same name in `setting` and `kept`, or in `label` and `kept_label`. An `entrypoint` or a `command` beside `kept_start`. `open` without `page`, or with a `page` whose container shares the server's network.

### 3.6 Words of the approval that the server never takes from anywhere else

The list of containers, their images and lines, what they start, their rights, accesses, folders, files and ports. What the server finds out by itself is the version within a line, the ports on 127.0.0.1, and the kept values. A click, a report or a registry can change none of the others.

### 3.7 The accesses

The policy's word is in C3 3.2. Each is allowed for an environment, not for a server as a whole.

| `access` | The policy's word | The app gets |
|---|---|---|
| `containers own`, `environment` or `all` | `containers` | The view for reading (C10 5.3): of its own containers, of the apps of its environment, or of all apps, and of Docker when this server shows it |
| `docker` | `docker` | A Docker of its own, as one of its containers. The image is `docker.io/library/docker`, no other. It has all rights inside |
| `vpn` | `vpn` | Rights over its own network, and `/dev/net/tun` |
| `home <address>/<bits>` | `home` | An address of its own in the network at home. `home auto` is reserved |
| `device <name> <path> <path inside>` | `device` | One device. The name is a kind, or a device that root named (C3 6.1). Both paths are in `/dev` |
| `all-rights` | `all-rights` | Every right that a program can ask for inside. On the server it stays the app's one ordinary user |
| `server-docker` | `server-docker`, with root's switch | The server's own Docker. **It owns the server** |
| `server-network` | `server-network`, with root's switch | The server's own network |

`docker_of` and a second container of the same app may use that app's own Docker. No access gives an app the server's root.

### 3.8 Which version is ready

The server looks for versions itself (C10 5.1). It writes down each tag of a line with its digest and the time when **it** first saw the two together. The publisher's date never counts. When a registry lists its tags in the order in which they were made, the list can start at the version that runs (C10 5.1.1).

A version is **ready** for a container when all of this is so:

1. The tag is in the line. It is higher than the one that runs, or it is the same tag with other content.
2. The server first saw this content at least `wait_days` ago, by its own clock.
3. The registry still gives this content for the tag.
4. It did not fail on this server for this app, and nobody went back from it. A person can still take it with `take`.
5. The server's rules still allow its registry.
6. It wants no port and no data folder that the running image does not want. Else it is `wants_more`, and the window prepares a `deploy` with them.

A version that people name themselves, as `digest` in a `deploy` or with `take`, does not wait. The window says how old it is.

The highest ready version is the one that the page offers and that a click takes. Containers whose images come from one publisher, the same registry and the same first part of the path, and that run the same version today, move together or not at all. The official images of Docker Hub are not one publisher.

Before it acts, root's part has the image fetched by its name, and compares what came with what the lookup had said. If it is different, the time counts from now.

**The next line.** When versions exist beyond the line, the page names the next one, in order and never the newest: from 16 to 17, not to 18. Taking it is a `deploy`.

### 3.9 How a change is carried out

| The app | What happens |
|---|---|
| Has no data folder, no lent folder that it may write to, and no access except `containers` | The steps of 3.1, with all its containers. The new ones start beside, in a network of their own and on ports for the moment, and must be healthy. Then the old ones stop, and the new ones start on the app's own ports. The pause is the app's own start time. It goes when Horizon opens apps to the outside |
| Every other app | The images are fetched while the app runs. Then it stops, the data is copied, the new containers start in their order, and must be healthy. Two versions never run on the same data |

- Data is copied only when an image changes, and at `undo`, `restore` and in a move. Another change starts on the same data.
- If a container does not get healthy, the old containers come back, on the copied data if there was a copy. The receipt says `rolled_back` and names the container. Its last 200 lines are kept until the next `deploy`, and the page shows them.
- If there was nothing before, the result is `failed`. The data folders that this `deploy` made are deleted, so that the next try starts fresh. Otherwise a database would keep the password of the failed try.
- With `copy = no` the old version comes back on the data as the new one left it. When a folder is too large to copy each time, the window asks before the touch: go without a copy, or let each update take a touch (`updates = touch`).
- After a crash of the server in the middle, the old version comes back in the same way: `rolled_back`, `interrupted`.

### 3.10 `health`

| `health` | Healthy when |
|---|---|
| `image` | The image's own check says so. An image without one counts as `running` |
| `kept` | The check that Docker had says so |
| `run` | The words in `health_arg` end with 0, run inside the container |
| `tcp <port>` | Something in the container takes a connection and keeps it for half a second. Any answer counts |
| `http <port> <path>` | It answers 200 to 399. The path is as in C1 `health`, at most 200 characters |
| `running` | It has run for 10 seconds without a restart |

`sw` always writes one down: the file's own, else `image` when the image has one, else `tcp` for the first port, else `running`.

One check at a time, each at most 60 seconds. At the start the next one comes 2 seconds later, afterwards every 30 seconds. After three failures the app is `unhealthy`. That is shown, and nothing is restarted for it. A container that ended is seen at once.

`tcp` and `http` are asked in the app's own network by a small program of StarWalk that runs as the app's user. So all of these are the app's own word. They show that it works, not that it is honest.

### 3.11 Copies, `undo` and `restore`

A **copy** is all data folders with `copy = yes`, taken while the app stands still.

| Copies | How many | How long |
|---|---|---|
| Made by the server before a change | The newest, and the first of each day | 7 days, at most 9 |
| Asked for with `backup` | At most 5 at a time, else `copies_full` | 7 days, until the work on backups says more |

A copy leaves a tenth of the disk free, and at least 1 GiB. Else nothing starts, and the receipt says how much is missing.

The images that `undo` or a copy needs stay on the server for as long as it does.

- **`undo`** goes one step back, for 7 days after an update, within the same approval. It copies today's data, and starts the version before on today's data. If that version cannot read it, the newer one comes back. The version that was left is not taken again by a click.
- **`restore`** copies today's data first. Then it puts back the chosen copy, with the approval and the versions of that time. That approval must fit today's rules, else `policy_denied`. It does not move anything from Docker again.
- **`remove` with `delete`** deletes data and copies. Nothing in a lent folder is touched.

### 3.12 Moving an app from Docker, and back

A `deploy` whose containers name `from_docker` is a move. The app may not exist in StarWalk yet.

1. The image goes from Docker to the app without a download. With `digest` the registry's own list for that digest must name it. If it does not, the image is fetched from the registry. With `image_id` it must have this id, else `source_changed`, and the window says that nobody but this server knows where the image came from.
2. The data is copied while the app still runs in Docker.
3. In Docker's copy the restart setting is switched off. Its containers stop, the last ones first. What changed since is copied, with the owners inside as they were.
4. The app starts as its own user, and must be healthy. If not, Docker's copy gets its restart setting back and starts again: `rolled_back`.
5. Docker's copy stays, switched off. For 7 days the page offers the way back. After that it shows the commands to delete it. StarWalk never deletes anything in Docker. As long as the app is here, neither a click nor a signed action starts that copy (`nothing_to_do`), because then both would run.

`source_gone`: Docker has no such container, volume or folder. `source_changed`: the container does not have that volume or folder. A folder that is never lent (C3 6.1) is never copied either.

**`move-back`** ends the app, keeps its data as `remove` with `keep` does, and starts Docker's copy with the restart setting that it had. What the app wrote since the move is not in it. A lent folder is the same in both, so nothing is lost there.

### 3.13 Files

The contents of all files travel as one part beside the text, one after the other in the order of their sections. The server cuts them by `bytes` and checks each digest. A file belongs to root inside, everybody inside can read it, and with `exec` everybody can run it. It is written anew only when its digest changes, so what an app wrote into it stays until then.

Horizon can read these files, and it can read `setting`. Until `sealed` comes (3.2), `sw` puts nothing that looks like a password there, and says so.

### 3.14 What only the server knows

Docker's settings hold passwords, and so do start commands, health checks and labels. What the server tells about a container in Docker goes through Horizon. So it names them and never shows them (C6 7.2).

| The approval says | The server takes |
|---|---|
| `kept = NAME` | the value of this setting |
| `kept_start = yes` | the entrypoint and the command |
| `health = kept` | the health check |
| `kept_label = NAME` | the value of this label |

In a move it takes them from Docker's container, writes them down for this app and this container, and keeps them for later approvals. A name it does not know is `no_value`. A new value is a `setting` instead.

### 3.15 Certificates

Added in revision 31. It is built after release 0.2.0. Until then a server refuses such an approval as `bad_format`.

An app that uses certificates of a CA has one section `[certificate <name>]` for each:

| Key | Type | Meaning |
|---|---|---|
| `ca` | 32 lowercase hex | The CA |
| `grant` | `id` | The standing permission on that CA (C12 3.1) |
| `name` | `host` | Repeats, sorted, 1 to 16. The names in the certificate, the same as in the grant |
| `use` | `server` or `both` | Without it `server`. `sw` shows `both` as a power of its own |
| `renewed` | `restart` or `keep` | What happens after a renewal. `sw` writes `restart`. `keep` is for an app that was tried and reads the files again by itself |

A container gets it with `mount = certificate <name> read <path inside>`. The folder holds `key.pem`, `chain.pem` and `ca.pem`, and only the app can read them. The key is made on the server and never leaves it.

An app starts when it has its certificates. After 10 minutes without one the change fails as `no_certificate`, and the old version goes on. An app is never stopped because its certificate ran out. The rest is in C12 9.

## 4. Signing

An approval is signed as a file, exactly as `ssh-keygen -Y sign -n starwalk-intent` signs it. The signatures are separate files, one per signer. They are not part of the approval. What is signed is the canonical bytes of the approval, or of a list (4.2), and only those.

Keys:

- `sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com`. Hardware keys (C1 6.5). The touch flag (`0x01`) must be set.
- `ssh-ed25519`. A software key. Accepted only if the node's policy has `power_software_keys = yes` (C3).

The verification steps are C1 6.4. The counter is recorded in the receipt and not enforced.

### 4.1 Who counts

A signature counts if all of this holds:

1. It verifies (C1 6.4) against a key in the node's policy.
2. The key type is allowed (above).
3. For a hardware key, the touch flag is set. If the environment has `verify_required = yes`, the user verification flag (`0x04`) is set too. A software key has no flags, so it never counts where `verify_required = yes`.
4. The person who owns the key (the policy's `signer` section) may act on this app and this action (3.1).

The approval is accepted only if the number of **different people** with a counting signature is at least what 3.1 asks for. Two keys that belong to one person count once.

### 4.2 Several with one touch: `starwalk-list` version 1

```text
format = starwalk-list
version = 1
approval = sha256:<hex>
approval = sha256:<hex>
```

`approval` repeats, sorted, 2 to 24 times. At most 2048 bytes and 32 lines. The approvals may be for several servers. The list is signed once, in the namespace `starwalk-list`, and an approval of a list needs no signature of its own.

A signature counts for an approval when it is over the bytes of the approval, or over a list that names its digest. Each of the two counts in its own namespace only. One key counts once. Each approval is checked and carried out by itself: when one is refused, the others go on. A server sees the digests of the others and nothing else of them.

## 5. What a node does

The helper runs these steps in this order and stops at the first refusal. The refusal code goes in the receipt (C6).

| Step | Check | Refusal |
|---|---|---|
| 1 | Sizes of the text, the files, the list and the signatures. At most 8 signatures | `too_large` |
| 2 | Each signature, over the bytes as they came (C1 6.4), against all signer keys in the current policy. A failing signature is set aside with its code. If none passes, refuse | `bad_signature`, `unknown_signer`, `key_type_denied` |
| 3 | The version, then the form of the list and the text, only now. The list names this text | `bad_version`, `bad_format`, `not_in_list` |
| 4 | The fields (section 3) and what must fit together (3.5). Each file has the size and the digest that the text says | `bad_format`, `digest_mismatch` |
| 5 | The node's clock is synchronised, `created` is not more than 60 seconds ahead, `expires` has not passed | `clock`, `not_yet`, `expired` |
| 6 | `node` is this node. The environment exists in the policy. If the policy pins the app to an environment, or the node already knows the app, the environment is that one. Except for `deploy`, the app or the container is there | `wrong_node`, `unknown_environment`, `wrong_environment`, `unknown_app` |
| 7 | The signers (4.1). Each signature that does not count is listed in the receipt with a code | `key_type_denied`, `touch_required`, `verify_required`, `scope_denied`, `not_enough_signers` |
| 8 | Used before, order, and `base` is the approval in force (section 6) | `replayed`, `old_generation`, `generation_gap`, `state_lost`, `base_changed` |
| 9 | The server's rules (C3): registry, limits, rights, accesses, devices, lent folders, waiting time, named memory. A new app does not pass `apps_max` | `policy_denied` |
| 10 | What this server can do now | `no_filter`, `device_missing`, `address_taken`, `cannot_lend`, `no_port`, `no_value`, `no_space`, `source_gone`, `source_changed`, `copy_gone`, `copies_full`, `nothing_ready`, `nothing_to_undo`, `nothing_to_do` |
| 11 | Write it down in the node's state, then act | the receipt |

**Signatures (step 2).** With no signature, the refusal is `bad_signature`. When none passes, it is the reason of the first. A signature that claims a software key while `power_software_keys = no` is set aside as `key_type_denied`, not `unknown_signer`. The claimed key is read for that code and for the fingerprint in the receipt (C6 5), and for nothing else.

**What is there (step 6).** An app that was removed with `keep` counts as there for as long as its data is.

**Counting (step 7).** When nobody counts, the refusal is the reason of the first signature that verified and did not count. When some count but too few, it is `not_enough_signers`.

**No generation (step 8).** For `docker` and `unlock`, which have no generation, step 8 is the id alone.

**Apps (step 9).** An app counts toward `apps_max` until it is removed, even if its deploy failed. A removed app that is deployed again counts as new.

**What can end differently (step 10).** A refusal of step 10 could end differently a minute later, so it joins the list in C10 4.2.

The state is written before the helper acts, together with a record that the action is open (C10). If the node stops halfway, the approval is already used and is never run again. After a restart the helper finds each open record that has no receipt, brings the app back to what it was, and writes a receipt that says `interrupted` (3.9, C10 6.4). The people sign a new approval if they still want the change.

**Busy.** At most 4 actions run at once, and one for each app. An approval beyond that is `busy`, and so is one that would be a 251st remembered id of its app: nothing is written down, and Horizon sends it again. It is not a decision, so it gets no receipt (C10 5). A click that is `busy` is over.

**The clock.** A node's clock is synchronised when systemd says so: `timedatectl show --property=NTPSynchronized` gives `yes`, which systemd takes from the kernel's own state (`adjtimex` with no `STA_UNSYNC`). The helper asks systemd because no safe Rust library calls `adjtimex`. A node with no time daemon never reports it, and so cannot accept approvals. The installer checks this before it finishes (C9).

## 6. Replay and order

The helper keeps this state in the documents of C10 6.1, root owned files that only it writes:

- Each accepted approval's `id`, until its `expires` has passed by 60 seconds.
- For each app, the highest `generation` accepted, and the environment of its first accepted approval. After `remove`, both are kept for 86460 seconds more, the longest an approval lives plus the skew, so that one that was held back cannot bring a removed app back. The report names both for that long, and for as long as the app's data is kept (C6 6), and `sw` goes on from there when somebody adds an app of that name.
- For each app, the digest of the approval in force.

An approval is refused as `replayed` if its `id` is in the state, and as `old_generation` if its generation is not higher than the app's. A generation more than 1000 above the app's is `generation_gap`: it would use up the numbers. It is refused as `base_changed` if its `base` is not the approval in force, or is absent and there is one. So when two people change the same app, the second one is told, and looks again.

**Lost state.** A node that was enrolled and finds its state missing or unreadable makes a new one and refuses every approval as `state_lost` until `max_validity` plus 60 seconds have passed. Any approval that was signed before the loss has expired by then. When there is no policy to give `max_validity`, the node waits 86460 seconds. When only one app's file is damaged, only that app's approvals wait (C10 6.1).

A limit to say plainly: a node that is restored from an old copy of its state can accept an unexpired approval a second time. The window is at most the policy's `max_validity`, one hour by default. Restoring a node's state is a root action. The advice is to wait out the window.

Another: someone who controls the node's clock can make an expired approval that was never applied valid again. The generation rule still refuses it if a newer one was applied.

## 7. What the person sees before the touch

`sw` makes these sentences from the bytes that it is about to sign, not from what Horizon or the page said.

- Everything that gives power, always: each image with its full name and its line, and "official image" only for those of `docker.io/library`, each access, each lent folder and whether the app may write there, rights beyond the usual, all rights, a folder without a copy, and updates by itself.
- For a change, what is new against the approval in force. The person's computer has that text by its digest, and the digest from the server's signed report. If the report is older than 2 minutes, it says so. If this computer does not know the server's report key yet (C6 9), it offers to compare it first.
- Whether the app opens in the home network. `sw` says: "Everyone in your network can open it. The app's own login protects it. The connection is not encrypted." In the window it is a choice of two, with the address: "In my network" or "Only on this server". The first is preselected when the app has a page and the server a private address (C6 6, `home_address`). Without such an address there is no choice.
- Settings as a number, and each changed one. A letter outside `!` to `~` is shown, and marked.
- A publisher that this person never allowed before, as a warning. `sw` keeps that list itself.
- What was left out of their file, and why.
- The full text, one key press away.

In the terminal, `sw approve <short reference>` fetches the approval and its signatures so far, runs the strict parser on it, and refuses to go on if the bytes are not canonical. It prints the sentences above first, and then:

1. The request digest, `SHA-256` of the bytes that get signed, in full and in the short form the web page shows: the first 6 and last 4 hex characters.
2. The approval **in full, exactly as it will be signed.** No field is left out, none is reworded, and a long line is wrapped at the terminal's edge with a mark, never cut. A wrapped line continues indented by two spaces, so that no piece of it can be read as a line of its own.
3. A few lines of help, marked as help: how many signers the server's last report asks for (C6 6), who has signed, as the keys of the signatures that Horizon holds, and how long is left.

Then it waits for the key. The digest is computed by `sw` from the bytes it is about to sign, never copied from what Horizon says. The web page shows the same digest, so a person can compare the two. If they differ, Horizon is lying to one of them.

## 8. Worked examples

Made and read back with a throwaway model. The digests of images are made up. They are in `examples/`, each with a signature: `intent-2`, `intent-2-photos` and `list`.

**The smallest approval.** The person typed `nginx`. Its SHA-256 is `f85c8ca1264623a1014e62a9a53d0fc16d2d93bb13bbf9cd797875cfabc005aa`.

```text
format = starwalk-intent
version = 2
id = 3m8v1x7c5n2b9k4j6h0g8f3d2s
node = app-1
app = web
environment = production
generation = 1
created = 1798106400
expires = 1798110000
proposer = admin-lead
action = deploy
wait_days = 3
updates = show
page = web 80

[container web]
image = docker.io/library/nginx
line = 1.*.*
version = 1.29.4
digest = sha256:1874c261eea6610b39a99058422701c857c2abe1d7b8f197b927a72a0f7b5409
rights = usual
port = 80
health = tcp 80
```

**A photo app that moves over from Docker.** It has a database, a folder of thumbnails that is not copied, one file, and the person's own photos as a lent folder. The two passwords stay on the server. Its SHA-256 is `208f5f1a44efd85c97c93f0f152c7b4883766c9b73183adfa9edcb9087bd9d80`.

```text
format = starwalk-intent
version = 2
id = 5q2w8r4t6y1p9a3s7d0f5g2h4j
node = app-1
app = photos
environment = production
generation = 1
created = 1798106460
expires = 1798110060
proposer = admin-lead
action = deploy
wait_days = 3
updates = show
page = server 3001
left_out = server: extra_hosts, the server itself

[container database]
image = docker.io/library/postgres
line = 16.*-alpine
version = 16.9-alpine
digest = sha256:26575987c12f53b1a42af45aaf6b0989d725ac88ee780cd15e509a33600a78a0
from_docker = ea34ce586a0ec7bff9eddd73f20efac3b6472abf9173d37998940e2cd833ebe3
rights = usual
health = run
health_arg = pg_isready
health_arg = -U
health_arg = photos
health_wait = 60
shm_mb = 128
stop_wait = 30
setting = POSTGRES_DB=photos
setting = POSTGRES_USER=photos
kept = POSTGRES_PASSWORD
mount = data database write /var/lib/postgresql/data

[container server]
image = registry.example.com/photos/server
line = 2.*.*
version = 2.4.1
digest = sha256:9b2bdb5cd8864054b35867b1dc7409e8a7c3419d312a04e0525819eeb0576e6f
from_docker = 3fd14685773d8cf6e2358372771d5c189f39b91b3de5895a0a142a6339f08ef3
called = photos_server
rights = usual
access = device graphics /dev/dri /dev/dri
port = 3001
health = http 3001 /api/ping
needs = database healthy
setting = DB_HOST=database
setting = GREETING=Sch\u{f6}ne Fotos
setting = TZ=Europe/Berlin
kept = DB_PASSWORD
mount = file photos-yml read /etc/photos.yml
mount = lent photos write /photos
mount = data thumbs write /thumbs

[data database]
copy = yes
from_docker = photos_db

[data thumbs]
copy = no
from_docker = /srv/photos/thumbs

[file photos-yml]
digest = sha256:2677bf1ddabc1c4f2ab96e472d87a537b844f5f588f74f0520d914937e211e53
bytes = 10

[lent photos]
path = /mnt/photos
user = 1000:1000
```

**Both with one touch.** The list, which is what the key signs:

```text
format = starwalk-list
version = 1
approval = sha256:208f5f1a44efd85c97c93f0f152c7b4883766c9b73183adfa9edcb9087bd9d80
approval = sha256:f85c8ca1264623a1014e62a9a53d0fc16d2d93bb13bbf9cd797875cfabc005aa
```

**The signed files in `examples/`.** `intent` is of version 1. It stays as it is: the tests of 0.1.0 read it, and the receipts and reports in C6 10 name it. The others are the three above. All were made with a software stand-in for a security key, so no hardware was used. The stand-in follows C1 6.4, and OpenSSH accepts its signatures. To check them with OpenSSH, from the `examples/` folder:

```
ssh-keygen -Y verify -f allowed_signers_intent -I admin-lead -n starwalk-intent -s intent.admin-lead.sig < intent
ssh-keygen -Y verify -f allowed_signers_intent -I admin-dev  -n starwalk-intent -s intent.admin-dev.sig  < intent
ssh-keygen -Y verify -f allowed_signers_intent -I admin-lead -n starwalk-intent -s intent-2.admin-lead.sig < intent-2
ssh-keygen -Y verify -f allowed_signers_intent -I admin-lead -n starwalk-intent -s intent-2-photos.admin-lead.sig < intent-2-photos
ssh-keygen -Y verify -f allowed_signers_list   -I admin-lead -n starwalk-list   -s list.admin-lead.sig < list
```

The first four print `Good "starwalk-intent" signature`, and the last one `Good "starwalk-list" signature`. These must fail, and do: the same command with `-n starwalk-policy` (wrong namespace), and the same command after one byte of `intent` is changed.

## 9. The click: `starwalk-click` version 1

### 9.1 The format

| Key | Type | Meaning |
|---|---|---|
| `id` | `id` | Used once |
| `node` | `name` | |
| `created` | `time` | |
| `verb` | 9.2 | |
| `app` or `docker` | `name` or `dockerid` | One of the two. Absent for `lock` |
| `by` | `name` | The person that Horizon names |

At most 512 bytes and 16 lines. **It is not signed.** Horizon says it, over the connection that the server opened. So the server believes nothing of it but the verb and the name, and `by` is written down as Horizon's word.

A click, ten days after the approval in section 8. Its receipt is in C6 10. The file is `examples/wire/click`:

```text
format = starwalk-click
version = 1
id = 7a4c2e9g1j5m8p3r6t0v4x7z2b
node = app-1
created = 1799006400
verb = update
app = photos
by = admin-lead
```

### 9.2 The verbs

| Verb | For Docker too | What it does |
|---|---|---|
| `start`, `stop`, `restart` | yes | |
| `update` | | Takes the ready versions of all containers of the app (3.8) |
| `undo` | | One step back (3.11) |
| `backup` | | Makes a copy now. The app stands still for it |
| `self-off` | | Ends the updates by themselves for this app, until the next `deploy` |
| `lock` | | From now on this server takes no click (9.6) |

There is no verb for all apps. Horizon makes a fresh click for each one. An app that 0.1.0 started takes `start`, `stop` and `restart`. It has no approval in force, so check 9 below does not apply to it.

### 9.3 The checks, in this order

| # | What | Code |
|---|---|---|
| 1 | Size and form | `too_large`, `bad_format`, `bad_version` |
| 2 | This server. At most 120 seconds old, and at most 60 in the future | `wrong_node`, `expired`, `not_yet` |
| 3 | The id was not used | `replayed` |
| 4 | `lock` and `self-off` act now. They only take away | the receipt |
| 5 | The server is not locked | `locked` |
| 6 | Not too many (9.4) | `rate` |
| 7 | The app or the container is there | `unknown_app` |
| 8 | The environment's `clicks` have this verb. For Docker it is the environment that the policy's `docker` names. For `update`: the approval does not say `updates = touch`, and the app has neither `server-docker` nor `server-network` | `click_denied` |
| 9 | The approval in force still fits the rules of today. Not asked for `stop` and `backup` | `policy_denied` |
| 10 | No other action runs for this app | `busy` |
| 11 | There is something to do, and space for it | `no_filter`, `nothing_ready`, `nothing_to_undo`, `nothing_to_do`, `no_space`, `copies_full` |
| 12 | Fewer than 4 actions run on the server | `busy` |

A click that acts gets a receipt. A click that does not gets an answer with its code, and is counted in the report.

**A change of the rules stops nothing that runs.** The report says that the app no longer fits, and the page says who can change that. It still starts again when the server does.

### 9.4 How many

10 clicks for an app in ten minutes, and 60 a day. For the server 30 a minute, and 2,000 a day. `lock`, `self-off` and `stop` are not counted. One that changes nothing, such as `stop` for an app that stands still, is `nothing_to_do` and leaves no receipt, so nobody can fill the journal with them. The numbers are in the program, not in the policy.

They are for a Horizon that was taken over: it can restart an app a few times, not without end.

### 9.5 Updates by themselves

With `updates = self` the server takes a ready version between 2 and 5 in the morning, by its own time zone, without any click. One app after the other. After the first that fails it stops for that night. The receipt has the kind `self`.

The environment's `clicks` must have `update`, and the app neither `server-docker` nor `server-network`. Else a `deploy` with `self` is `policy_denied`. A lock does not end it, because it does not come from Horizon.

### 9.6 The lock

`lock` is a click, so anybody who may click can stop all clicks on a server at once. The server writes down the time. Only root on the server or an `unlock` ends it. The `unlock` names the time from the signed report. So nobody can keep an old one and use it for the next lock. A second `lock` on a locked server changes nothing, not even the time. Else a taken Horizon could make each `unlock` worthless while it is on its way.

Signed approvals work on a locked server.

## 10. Open points

1. **Passwords.** Horizon can read settings and files until `sealed` comes (3.2, 3.13).
2. **Backups.** How long a copy that people asked for stays, and where, is left for the work on backups.
3. **The pause** of an app without data goes when Horizon opens apps to the outside (3.9).
4. **A node with no time daemon cannot accept approvals.** It cannot know when one expires. The installer says so.
5. **The counter is not enforced** (C1 section 9).

What was tried so far, and what was not, is in `README.md` of this folder.

## 11. Tests and fuzz targets

From phase 1:

- `intent_parse`: arbitrary bytes into the intent parser. Fuzz.
- `intent_fields`: every field at its boundary values, and every combination that must be refused.
- `intent_order`: one case for each refusal code in section 5, and a check that the checks run in the listed order.
- `image_registry`: look-alike host names, a port, user information in the reference, a tag where a digest belongs, a registry that is not listed.
- `quorum`: two keys of one person count once. A software key under `power_software_keys = no`. A missing touch flag. A signer out of scope. An environment that wants user verification.
- `replay`: the same approval twice. A lower generation. A gap. A restart between the state write and the action. Lost state and the wait. A clock that is not synchronised.
- `health_check`: a `tcp` hold that closes at once, an `http` answer that is not a status line or has a bad status, a slow starter that passes at the end, and each other form of 3.10.
- `deploy_switch`: the four steps of 3.1 on a real node: the app's own port and a temporary one, a failed first check (nothing changes), the switch, a failed second check (the old version comes back), and the old image kept until the second check has passed. A removed app frees its port.
- `approval_view`: what `sw approve` prints for the example, byte for byte, and a refusal on bytes that are not canonical.
- `sshsig_vectors`: see C1 section 10. The files in `examples/` are the first vectors.

With revision 23. Each name is a test that must exist before the part it names is done:

- The approval: `every_key_has_one_place`, `names_must_exist`, `needs_in_a_circle`, `files_match_their_digests`, `list_signature_counts_once_per_key`, `approval_not_in_list`, `base_changed_when_two_people_change_one_app`, `failed_deploy_keeps_the_old_approval`, `unlock_names_the_lock`, `removed_data_is_only_what_was_named`.
- Versions: `version_waits_by_our_own_clock`, `new_content_starts_to_wait_again`, `failed_version_is_not_taken_by_a_click`, `version_that_wants_more_is_not_taken`, `images_of_one_publisher_move_together`, `next_line_is_the_next_not_the_newest`.
- A change: `data_app_never_runs_twice`, `failed_update_brings_back_version_and_data`, `first_deploy_that_fails_leaves_no_folder`, `no_space_starts_nothing`, `undo_keeps_todays_data`, `restore_needs_a_signature`, `move_back_starts_dockers_copy_with_its_old_setting`, `move_fails_and_docker_goes_on`, `kept_value_is_in_no_answer`.
- The click: `click_twice_is_refused`, `click_after_two_minutes_is_refused`, `click_cannot_add_a_power`, `click_on_a_locked_server`, `too_many_clicks`, `click_needs_a_fitting_approval`, `owner_of_the_server_updates_with_a_touch`, `lock_always_works`, `second_lock_keeps_the_time`, `moved_container_never_starts_twice`.
- Fuzz targets: `approval`, `list`, `click`.

## 12. What an attacker gets

| If this happens | They get |
|---|---|
| Horizon changes an approval after it was signed | A refusal as `bad_signature`: the signature covers the exact bytes |
| Horizon shows one approval and has a person sign another | Nothing. `sw` builds the digest, the sentences and the text it shows from the bytes it signs, not from what Horizon says |
| Somebody shows a signature over a list as one over an approval, or the other way round | Nothing. It does not verify, because the namespace is part of what is signed |
| Horizon replays an old signed approval | A refusal: the id is remembered, the approval has expired, and the generation is not higher |
| Horizon replays an old approval after the node's state was restored from a backup | An accepted approval, if it has not expired. At most `max_validity`, one hour by default. The advice is to wait it out |
| A taken Horizon says clicks | It can stop, start, restart and undo apps and take ready versions, within the limits of 9.4, where clicks are on. It can lock a server. No new app, image, line, setting, folder, access or port. No data deleted or put back to an old state. No clicks on a server set to Strict (C3 3.4) |
| A taken Horizon and a taken publisher together | A bad version runs after the waiting time, with what that one app was allowed, and no more. It is seen for as long as it waits |
| A taken publisher only | The same, when somebody clicks update or lets the app do it |
| A taken registry, or somebody on the way to it | They can hold a version back, or offer a bad one, as a publisher can. An image that a digest names cannot be changed |
| A click that was seen before, or is older than two minutes | A refusal as `replayed` or `expired` |
| A false name in `by` | Nothing: the receipt says that it is Horizon's word |
| One signer where two must agree | A refusal as `not_enough_signers`. One signer is enough for the daily actions, also on a strict server: they add nothing that was not allowed |
| Two keys of one person | One signer, not two |
| A software key where the node wants hardware | A refusal as `key_type_denied` |
| A signature made without a touch | A refusal as `touch_required` |
| A signer acting outside their scope | A refusal as `scope_denied` |
| A taken agent process on the node | What a taken Horizon gets, for this node. The helper verifies again and does not trust the agent. It can also refuse to carry approvals, and then the node does nothing |
| A taken Horizon that withholds approvals | A node that does nothing, and a missing receipt that people can see |
| An approval for another node | A refusal as `wrong_node` |
| An approval that calls a production app `staging` to ask for fewer signers | A refusal as `wrong_environment` once the node knows the app or the policy pins it. For a new app the signers see the environment before they sign |
| A false name in `proposer` | Nothing: it carries no authority and each signer decides on what they read |
| A node whose clock someone controls | An old, never applied approval made valid again, if no newer one was applied. The node refuses all approvals if its clock is not synchronised |
| An approval that uses up the generation numbers | A refusal as `generation_gap` beyond 1000, and the signers see the number before they sign |
| A reason or a setting that tries to look like part of the approval | Nothing: the whole text can be read as it is, one key per line, and a line break in a value is written as `\n` |
| A bad compose file that somebody was given | The person sees a request that looks useful. If they allow it, it runs with what they allowed, and nothing that the window did not name |
| A person's computer is taken over | It can show one thing and let the person sign another. With two signers it needs two computers. It cannot sign without a touch |
| An app that is bad, or was taken over | What people allowed it, inside its own walls (C9 14). With `server-docker` or `server-network` it has the server, or all that the server reaches. That is why root switches them on, and why each update of such an app takes a touch |
