# Give Horizon its own machine

How to set Horizon up for servers you rely on: Horizon on one machine, your apps on others.

## Why

On one machine, root on that machine has everything: Horizon and your apps. On separate machines, someone who takes over Horizon's machine still cannot change anything on your servers. That is the promise Horizon is made for. [How safe is it?](security.md#one-machine-or-two)

## Set it up

1. Take a small machine for Horizon alone. 1 GiB of memory is enough. It needs no Podman, and nothing else should run on it.
2. Give it a DNS name if you can, such as `horizon.example.com`. The address cannot change after setup, and a name can move with you.
3. Follow the [quick start](quick-start.md), with one difference: in step 4 of setup, choose **Another server**.
4. Install [`sw`](quick-start.md#4-install-sw) and sign in. Register your signing key first, under **Keys and access**, **Signing keys**.
5. [Add your first server](add-a-server.md) with `sw node add`.

Let people reach port 8443 and servers reach port 9443. Nothing else needs to be open. A private network or a VPN is the better place while this is an early release.

Then [make a backup](backup.md), and keep it on another machine.

## You already have everything on one machine

There is no command that moves Horizon off it, and we have not tested a way that keeps the apps running. Until there is one, start again on the new machine:

1. Set up Horizon on its own machine, as above.
2. Deploy your apps to a new server from there. They hold no data in this version, so nothing is lost.
3. When they run, retire the old machine.
