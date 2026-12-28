# T3: the window on a person's computer

Trial result, 28 Dec 2026. Throwaway work, not a contract. Two small programs showed the same made up request: a new app, what it may do, who can open it, a password field and a button. Neither signed anything, held a key or used the network.

**Tried on** a Mac with Apple silicon and 8 GB of memory, macOS 27. The numbers for Linux come from the package lists only. Nothing was built or started there.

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

**Decided:** the web view (Rohan, 28 Dec 2026). With it come one more exception in `docs/design.md` section 15, for HTML and CSS in the window, and the licence of `option-ext`.

**What follows**

- The window can use the style of the pages.
- On Linux `sw` is one static file today, and a window cannot be part of such a file. How the window gets there is still to be tried. The terminal can do everything that the window can.

**Not tried:** the link `starwalk:` from Safari, Chrome and Firefox, a screen reader, light mode, and Linux.

## What an attacker gets

| Who | What they get from this |
|---|---|
| Somebody who finds a fault in the system's web view | They have to get something of theirs into the window first. It loads no page from outside and runs no script. Names and texts from a server are shown there, so the window must treat them as text and nothing else. With code in the window they have what the next line says |
| Somebody who takes over a package of the window | Code on the computer of the person who approves. It can read what is typed into the window, and show one thing while another is sent to be signed. It finds no key there, and gets one signature for each touch |
| Anybody else | Nothing. The trial left no code in the product |
