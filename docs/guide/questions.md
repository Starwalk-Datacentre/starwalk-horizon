# Questions

Short answers to what people ask first.

## Before you try it

**Is it ready for production?** No. Try it, break it, and tell us what happened.

**How is it different from Coolify?** Coolify connects to your servers over SSH with a private key it keeps, and needs root or passwordless `sudo` there. That lets it do a lot, and it does far more than Horizon today. Horizon keeps no such key. The price is one more step: you approve each change yourself.

**Do I need a security key?** To use it properly, yes. To look around, [an ordinary SSH key](without-a-security-key.md) will do.

**Is it not annoying to approve every deploy?** It is one command and one touch. If you deploy forty times a day from CI, Horizon is not for you yet.

**Can it run my app?** If it is a public image that needs no settings and keeps no data, probably. [Check in a minute](your-own-app.md#1-check-that-your-app-fits)

**What does it cost?** Nothing. It is open source, under Apache 2.0.

**Does it send data to you?** No. There is no telemetry, and the pages load nothing from other sites.

## Running it

**Can I put it on the internet?** It is built for that. Without a certificate nobody gets as far as the login. It is still an early release with no outside audit, so a private network or a VPN is the better place for now.

**What if Horizon goes down?** Your apps keep running. You cannot approve changes until it is back.

**Do my servers need open ports?** Not for Horizon. They connect out to it.

**Can a server sit behind my home router?** Yes, for the same reason.

**Can I change Horizon's address later?** No. The certificates name it. Use a DNS name from the start, because a name can move with you.

**Does it renew certificates?** Horizon and your servers renew theirs by themselves. Yours lasts a year. For the last 60 days Horizon offers you a new package after you sign in.

**Is there a phone app?** No. The pages work on a phone. Approving needs `sw`, on a Mac or Linux.

**Does `sw` run on Windows?** Not yet.

## Why is it like this?

**Why does it say node in some places?** That is the older word for server. They mean the same.

**Why can I not use a tag such as `latest`?** Because a tag can point to something else tomorrow. You would approve one thing and get another.

**Why no terminal in the browser?** A shell in the panel would hand your servers to whoever takes the panel. That is the one thing Horizon exists to prevent.

**Why is there no sign up page?** Because nobody should see a page at all before you have let them in.
