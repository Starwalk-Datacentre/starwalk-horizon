# T5: an app that opens in the home network

Trial result, 27 Dec 2026. Throwaway work, not a contract. It answers what point E of contracts revision 32 left open.

**Tried on** Debian 13 (Podman 5.4.2), Ubuntu 24.04 (Podman 4.9.3) and Rocky 9 (Podman 5.8.2). All three ran as containers with systemd on one Debian 13 host, so they shared its kernel. A small web server ran in rootless Podman in a network of its own, published on 127.0.0.1 and on the server's private address. A fourth machine asked for the page, once from the same network and once from a foreign address with a route to the server.

| Question | All three systems |
|---|---|
| Does somebody in the same network get the page? | Yes |
| Does a foreign address get it? | No, the rule drops it. Without the rule: yes |
| Does the server itself still get it, on 127.0.0.1? | Yes |
| What does the app see as the visitor's address? | An address of its own network, for every visitor |
| The server's address changes while the app runs | The app runs on. The page is closed at both addresses |
| The app starts again with the old address in its unit | Podman refuses: `cannot assign requested address` |
| The app starts again with the new address | It works |
| Another table in the packet filter closes the port | It stays closed. Our `accept` does not open it |

**What follows**

- The address is read at each start, never written down for good.
- Without a private address the app starts on 127.0.0.1 only.
- The server cannot open a port that its own firewall closes. It shows the command instead.
- The window and the guide say that an app does not see who visits.

**Not tried:** a real home router, a kernel other than Debian's, IPv6, `ufw` and `firewalld` themselves, and an address that comes late after a start of the server.

## What an attacker gets

| Who | What they get from this |
|---|---|
| A device in the same network | The app's page. It can read what passes when it can listen on that network |
| Somebody outside it, while the rule stands | Nothing |
| Somebody outside it, in the seconds after another program emptied the packet filter | The app's page, if they have a way to the private address |
| Anybody else | Nothing. The trial left no code in the product, and what it made on the test machines is gone |
