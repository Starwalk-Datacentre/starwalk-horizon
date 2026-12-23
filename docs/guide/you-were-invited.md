# You were invited

At the end you are signed in to your team's Horizon. You do this once, and it takes about five minutes.

Horizon is the panel your team uses to run apps on its own servers. There is no sign up page. People get in only when an Admin invites them. You need four things from yours:

| What | How it should reach you |
|---|---|
| The address, such as `https://horizon.example.com:8443` | Any way you like |
| A file, `starwalk-access-NAME.p12` | By email or chat |
| A passphrase of five words | By a call or another app, never with the file |
| An activation code, such as `K7Q2-M9XP` | With the passphrase. It works once, within 24 hours |

> [!WARNING]
> Did the file, the passphrase and the code all come in one message? Ask for new ones, because someone else may have read it. And if you did not expect an invitation, call your Admin before you import anything.

## 1. Import the file

The file holds a certificate that lets your browser reach Horizon, and the root it trusts.

### On a Mac

1. Open Keychain Access and choose **login**. iCloud refuses the file.
2. Choose **File**, then **Import Items**. Pick the file and type the five words.
3. Open the access CA root that came with it and set it to **Always Trust**.

### On Windows

1. Double click the file.
2. Choose **Current User** and enter the passphrase.
3. Put the root in **Trusted Root Certification Authorities**.

### On Linux, and in Firefox everywhere

Firefox keeps its own list of certificates, and so does Chrome on Linux.

1. Open **Settings**, then **Privacy and Security**, then **View Certificates**.
2. Import the file under **Your Certificates**, and the root under **Authorities**.

Now restart your browser completely. It reads certificates only when it starts.

## 2. Activate your account

1. Open the address from your Admin. Your browser asks which certificate to use. Pick the one with your name.
2. Type the activation code.
3. Choose a password of at least 12 characters. Your Admin never sees it.

**You should see** "Welcome" and your name.

Did the connection get refused, or does the browser ask for a certificate you do not have? [The browser does not open Horizon](troubleshooting.md#the-browser-does-not-open-horizon). Does the code not work? You have five tries. After that, ask your Admin for a new code.

Delete the `.p12` file from your downloads and your mail now, unless you will use `sw`. Then keep it, with the passphrase in your password manager.

## What you can do now

That depends on the role your Admin gave you.

| Role | You can |
|---|---|
| **Viewer** | See apps, servers and the audit log |
| **Auditor** | Read the audit log and reports |
| **Operator** | Also propose changes, sign them and read logs |
| **Admin** | Also add people and servers |

Operators and Admins need two more things before they can approve a change: [a signing key](signing-keys.md), and [`sw`](quick-start.md#4-install-sw) on their computer.

Your sign in ends after 30 minutes without use. Your certificate lasts a year, and Horizon offers you a new one for the last 60 days.
