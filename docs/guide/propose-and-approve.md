# Propose and approve

What the fields of a change mean, what `sw` shows you before you sign, and what happens after.

Every change to a server takes the same road: somebody proposes it in the browser, somebody approves it in a terminal, and the server decides.

## Propose a deploy

Open **Proposals** and choose **Propose a deploy**. Admins and Operators can do this.

| Field | What it means |
|---|---|
| Server | Where it runs |
| App | A new name makes a new app. The same name updates it. Lowercase letters, digits and hyphens, up to 40 |
| Environment | `production` or `staging`. The server's rules can ask for more signatures in one than in the other. An app stays in its environment |
| Image | Registry, path and digest. [How to find a digest](your-own-app.md#2-find-the-digest) |
| Container port | The port the app listens on inside the container |
| Health check | **HTTP** wants a status from 200 to 399. **TCP** wants a connection that stays open |
| Path | For HTTP only. It starts with a slash |
| Memory, CPU | Empty means the limit in the server's rules. You can ask for less, never for more. 1000 millicores are one core |
| Wait | How many seconds the health check may take to pass. Empty means 30, and 600 is the most |
| Reason | One line for the person who signs |
| Expires | People must sign before then. The list ends at the longest time that a server accepts, which is **In 1 hour** for a new one. [Allow more time](server-rules.md#give-people-more-time-to-approve) |

Nothing runs after you press **Propose deploy**. Horizon has written it down, and that is all.

## Approve it

The proposal's page shows the command. `sw proposals` lists everything that waits.

**On your own computer**:

```sh
sw login
sw approve 7k2f9qxm
```

`sw login` lasts for an hour. The code is the first eight characters of the proposal's id.

**You should see** the whole change, word for word as you will sign it:

```text
Proposal 7k2f9qxm: deploy shop to app-1 (production)
Request digest 3f9a41...c2d0
...
node = app-1
app = shop
environment = production
action = deploy
reason = Release 2026.12.3: checkout fix
image = registry.example.com/shop@sha256:3f9a41c2...
port = 8080
health = http:/healthz

Signed so far: nobody. Expires in 59 minutes.
Touch your key to sign as admin-ops, or press Ctrl-C.
```

> [!WARNING]
> This is the moment that counts. Read the server, the app and the image, and compare them with what you wanted. The browser page comes from Horizon. If somebody had taken over Horizon, the page could say one thing and ask you to sign another. What `sw` prints is what gets signed.

Touch your key to sign. To say no, press Ctrl-C and let the proposal run out.

## What happens then

| The page says | What it means |
|---|---|
| Waiting for signatures | Nobody has signed yet |
| Sent to the server | The server has it. It may be downloading the image |
| Needs another signature | The server wants more people, or another key. Someone else can still sign |
| Applied | The new version runs |
| Rolled back | It failed its check, and the old version is running |
| Refused | The server said no, and this proposal is over. [Why was my change refused?](refusals.md) |
| Ended | Its time ran out. Propose it again |

The server does this with a deploy it accepts:

1. It downloads the image and checks that it has the digest you signed.
2. It starts the new version beside the old one, on a port of its own, and runs the health check.
3. It stops the old version and starts the new one on the app's own port.
4. It checks again. If that fails, the old version comes back.

## Propose a removal

Choose **Propose a removal**, pick the app, and approve it the same way. The container, its images and the user it ran as are deleted. That cannot be undone, but you can deploy the same digest again.

## Two people for one change

If the server's rules ask for two signatures, two different people run `sw approve` with the same code. Two keys of one person count once. [Ask for two approvals](server-rules.md#ask-for-two-approvals)
