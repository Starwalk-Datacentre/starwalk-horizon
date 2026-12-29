# T3: the window on a person's computer

Trial result, 28 Dec 2026. Throwaway work, not a contract. Two small programs showed the same made up request: a new app, what it may do, who can open it, a password field and a button. Neither signed anything, held a key or used the network.

**Tried on** a Mac with Apple silicon and 8 GB of memory, macOS 27. The numbers for Linux in this table come from the package lists only. The web view was built and used on Linux later the same day, see below.

| | The system's web view (`wry` 0.58, `tao` 0.38) | Draws itself (`egui`, `eframe` 0.38) |
|---|---|---|
| Outside packages on a Mac | 78 | 119 |
| Outside packages on Linux | 138 | About 206 |
| Size of the program | 0.8 MB | 2.5 MB |
| Time to open, after the first time | 0.3 to 0.6 seconds | About 0.2 seconds |
| Memory | 22 MB, and about 41 MB in three programs of the system | 44 MB |
| Our rules for outside code | One licence to allow: MPL-2.0, for `option-ext` | Clean on a Mac. Refused on Linux: `zbus` has a known fault (RUSTSEC-2026-0724), and three packages beside it are no longer maintained. All four belong to the part for screen readers |
| Needed on a Debian without a desktop | GTK 3 and WebKitGTK 4.1, up to 125 MB to download | Libraries for graphics, X11 and Wayland, up to 43 MB |

**Seen with the web view**

- It works with script in the page switched off, with a content security policy that allows only the window's own style and font, and with every address refused that is not the window's own.
- What a person types reaches the program with the form. A test word with special characters arrived unchanged.
- The Tab key reaches every control only when the web view's setting for it is on. `wry` turns it on. This was seen with the same page in a small test window, not in the trial program itself.

**The link `starwalk:`, tried with Safari 27.2**

| Question | Answer |
|---|---|
| Does a link on a page open the window, with the address whole? | Yes, with the window closed before |
| Does the window refuse an address that is not one of ours? | Yes |
| Can `sw` alone, one file, take the link? | Not on a Mac. The system hands a link to an app with a list of what it opens (`Info.plist`), so the window has to be such an app |
| Where does the app have to be? | Not in a temporary folder: the system knew the app there and did not use it. In a normal folder it did |
| Can the server send a button's press straight on to `starwalk:`? | No. Our own header `form-action 'self'` stops it, and the person sees nothing |
| Can the button's answer be a page of Horizon that goes on to `starwalk:` by itself? | Yes, without script and without a weaker header. The link stands on that page as well, for somebody whose computer does not know StarWalk |

**Decided:** the web view (Rohan, 28 Dec 2026). With it come one more exception in `docs/design.md` section 15, for HTML and CSS in the window, and the licence of `option-ext`.

**What follows**

- The window can use the style of the pages.
- The button's answer is a page of Horizon that goes on to the window. The header stays as it is.
- On a Mac the window is a small app beside `sw`. Who puts it there, and where, is in C9 4.1 (contracts revision 36).
- On Linux `sw` is one static file, and a window cannot be part of such a file. So the window is a program of its own on both systems. The terminal can do everything that the window can.

**The web view on Linux,** 28 Dec 2026, on Arch Linux with GNOME 51, GTK 3.24 and WebKitGTK 2.54, in a desktop session without a screen, with keys pressed by a program:

| Question | Answer |
|---|---|
| Does it look the same? | Yes, with the same page and style |
| Time to open | 0.4 to 0.7 seconds |
| Size and memory | 0.8 MB. 96 MB, and about 220 MB in two programs of the system, without a graphics card |
| Does a form arrive whole? | Yes, with special characters and umlauts. `wry` needs its option `linux-body` for that |
| Is script off? | Yes, also for the program itself |
| The Tab key | Reaches the choice, the password, the document and the button, in that order |
| What a screen reader gets | Every control with its name and its explanation. Read by a program, not heard |
| The link, through the desktop | One `.desktop` file is enough. `gio open` and `xdg-open` hand it over whole |
| The link, from Firefox 160 and Brave 1.98 | Both ask first, by the name StarWalk, with a box to remember the answer. The page that goes on by itself works in both. The last press on their button was not made |
| A passphrase without a terminal | `ssh-keygen` asks a helper program, only with `SSH_ASKPASS_REQUIRE=force`. It asks once |

The WebKitGTK of the package list was newer than one library of that machine, which reads pictures in the JPEG XL format. The trial used the older one. The window shows no such picture.

**Not tried:** how often Safari asks before it opens the window, Chrome itself, a person with a screen reader, light mode, a PIN of a real security key, and an app in `/Library/StarWalk`.

**On Debian 12 and Ubuntu 24.04,** 29 Dec 2026, in containers with a made up screen: the window that is built on Debian 12 installs on both with `get.sh` and one package of the system, `libwebkit2gtk-4.1-0`. A link opens it for a person who is not root. Its pages were not looked at there. The program is 1 MB.

## What an attacker gets

| Who | What they get from this |
|---|---|
| A stranger's web page with a `starwalk:` link | It can make the window open. The address is checked before anything else, and a code that Horizon did not make for this person opens nothing |
| Another app on the same computer that says it opens `starwalk:` links | It may get the link in place of the window. The code in it is of no use without the person's certificate, but it can show a window that looks like ours |
| Somebody who finds a fault in the system's web view | They have to get something of theirs into the window first. It loads no page from outside and runs no script. Names and texts from a server are shown there, so the window must treat them as text and nothing else. With code in the window they have what the next line says |
| Somebody who takes over a package of the window | Code on the computer of the person who approves. It can read what is typed into the window, and show one thing while another is sent to be signed. It finds no key there, and gets one signature for each touch |
| Anybody else | Nothing. The trial left no code in the product |
