# Run your own app

At the end your own container runs on your server, and you know how to update it and how to go back.

**You need** a Horizon with one app on it, as after the [quick start](quick-start.md), and an app in a public container image.

## 1. Check that your app fits

A server gives every app the same small box:

- **It gets no root rights.** All of them are dropped, also when the image starts as root.
- **It has no settings from outside.** No environment variables, no start command and no files yet. The image runs as it is.
- **It forgets.** Nothing it writes survives an update or a restart.
- **It has limits.** 512 MB of memory and 256 processes, unless the server's rules say otherwise.

You can find out in a minute whether your image lives with that. This runs it with the same limits.

**On the server**, with your image and its port in the first two lines:

```sh
image=docker.io/nginxinc/nginx-unprivileged:1.29-alpine
port=8080
podman run --rm --name try --security-opt=no-new-privileges --cap-drop all \
  --sysctl net.ipv4.ip_unprivileged_port_start=0 --pids-limit 256 --memory 512m \
  --publish 127.0.0.1:18080:$port $image
```

**On the server**, in a second terminal:

```sh
curl -i http://127.0.0.1:18080/
```

**You should see** an answer that starts with `HTTP/1.1 200` or another number from 200 to 399. Press Ctrl-C in the first terminal to stop it.

Does it stop with "Operation not permitted"? Then the image wants root rights. The official `nginx` image does. Many projects publish a second image that does not, such as `nginxinc/nginx-unprivileged`. For your own image, add a `USER` line to its Dockerfile and let it listen on a port such as 8080.

## 2. Find the digest

Horizon takes an image only by its digest, the long code after `@sha256:`. A tag such as `latest` can point to something else tomorrow. A digest cannot, so what you approve is what runs.

**On the server**, after step 1 the image is there already:

```sh
podman image inspect --format '{{index .RepoDigests 0}}' $image
```

**You should see** the full name to copy:

```text
docker.io/nginxinc/nginx-unprivileged@sha256:0c79d56aee561a1d81c63f00eee5fb5fe29279560cdc55e91425133104c7fbe6
```

Docker Hub and GitHub show the digest on the page of an image too. The name must start with the registry, so write `docker.io/library/nginx` and not `nginx`.

## 3. Propose and approve it

In Horizon, open **Proposals** and choose **Propose a deploy**:

| Field | What to enter |
|---|---|
| App | A new name makes a new app. Lowercase letters, digits and hyphens |
| Image | The full name from step 2 |
| Container port | The port your app listens on inside the container |
| Health check | **HTTP** with a path that answers 200 to 399 without a login. **TCP** for anything that does not speak HTTP |
| Wait | How long your app may take to start. Empty means 30 seconds |

[Propose and approve](propose-and-approve.md) explains every field. Then run the `sw approve` command that the page shows.

**You should see** "applied it" on the proposal's page. The server downloads the image first, so a big one can take a few minutes. Until then the page says "Sent to".

Your app's page, under **Apps**, shows its port on the server. An app keeps that port for as long as it exists.

**On your own computer**, open a tunnel to it, with your app's port in place of `20001`:

```sh
ssh -L 8080:127.0.0.1:20001 you@10.0.0.5
```

Then open `http://localhost:8080`. To give it a real address, see [Give an app a domain](domain-and-https.md).

## Update it

Propose a deploy with the same app name and the new digest. The server starts the new version beside the old one and checks it on a port of its own. If the check passes it switches over. If not, the old version was never touched.

At the switch the app is away for as long as it takes to start, which is under a second for a small one.

## Go back to an older version

Propose a deploy with the old digest. The app's page lists what ran before, with the proposal behind each version. Going back needs your approval like any other change.

## Remove it

Choose **Propose a removal** under **Proposals**, and approve it the same way. The server deletes the container, its images and the user it ran as. Its port is free again.

## When it does not start

| The page says | Look here |
|---|---|
| `health_failed` | The new version stopped, or did not answer in time. Run step 1 again and read what it prints. Check the port and the path too. For a slow app, raise **Wait** |
| `pull_failed` | The server could not download the image. Is it public, and is the digest complete? |
| `policy_denied` | The server's rules do not allow it. A new server takes images from `docker.io` only. [Allow another registry](server-rules.md#allow-another-registry) |

[Every reason, with its fix](refusals.md)
