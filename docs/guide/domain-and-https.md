# Give an app a domain

At the end people reach your app at an address such as `https://web.example.com`.

Horizon does not do domains or HTTPS yet. Apps listen on `127.0.0.1`, which only the server itself can reach. So you put a reverse proxy on the same server, and Horizon does not manage it. If you already run Caddy, nginx or Traefik there, you only need the last step.

This page uses [Caddy](https://caddyserver.com), because it gets the HTTPS certificate by itself.

**You need** a server with ports 80 and 443 open to the internet, and a DNS record for `web.example.com` that points to it.

## 1. Find the app's port

Open **Apps** in Horizon and choose the app. **Port on the server** shows a number such as `20001`. The app keeps it for as long as it exists, also when you update it.

## 2. Install Caddy

**On the server**, Debian 12 or later, or Ubuntu 24.04:

```sh
sudo apt install caddy
```

Caddy's site has [the lines for other systems](https://caddyserver.com/docs/install).

## 3. Point it at the app

**On the server**, open Caddy's file:

```sh
sudo nano /etc/caddy/Caddyfile
```

Replace what is in it with your own address and port:

```ini
web.example.com {
	reverse_proxy 127.0.0.1:20001
}
```

**On the server**, load it:

```sh
sudo systemctl reload caddy
```

**You should see** your app at `https://web.example.com` within a minute.

## Keep in mind

- **Everyone can now reach the app.** Horizon's certificate protects Horizon, not your apps. An app without a login of its own is open to the world.
- **Other ports stay closed.** Do not open 20000 to 20999 in your firewall. The proxy is on the same machine and needs no opening.
- **Do not put Horizon itself behind the proxy.** It checks your certificate on the connection, and a proxy in between ends that connection.
- **An update has a short gap.** While the new version takes over, the proxy answers with an error for as long as the app takes to start.
