# The StarWalk Horizon UI design

Forty three screens and a screen map (44 boards), with made up data (`web-1`, `edge-1`, `web.example.com`, 10.0.0.x). Look and structure: `docs/ui-direction.md`.

## Look at it

- The design canvas, a private link that the maintainer holds. Play it and use the sidebar to move between pages.
- Or open `design/Main.dc.html` in a browser. The pages link to each other. This copy uses your system fonts. The canvas loads Geist from Google Fonts.

## Change it

The files in `design/` are generated. Edit the Python in `src/` and rebuild:

```bash
python3 docs/mockup/src/build.py
```

| File | What it holds |
|---|---|
| `src/kit.py` | Colours, icons, small parts (buttons, cards, tables), the page shell, the star chart |
| `src/parts.py` | Larger parts shared by several pages |
| `src/pages1.py` to `src/pages4.py` | The pages, in four areas, and the screen map |
| `src/pages5.py` | The first run (install, setup, first home), sign in, people and roles, add person, manage person, add a server |
| `src/forms.py` | Form parts: fields with their refusals, selects, the effect lines, the access pass |
| `src/pages6.py` | Propose a deploy, propose a removal, remove a server, renew a certificate |
| `src/pages7.py` | Sign in, activation and setup when something goes wrong, setup going live and finishing |
| `src/pages8.py` | The error pages and the empty pages |
| `src/pages9.py` | The phone boards (390 wide) and the tablet board (820 wide) |
| `src/heights.json` | Each page's measured height. Add about 80 px: over tall beats clipped |
| `design/canvas.json` | The map of the canvas: where each page sits and what the notes say |

Then send the changed files to the artifact as `project/<name>`. No script is used anywhere in the design files.

A page with a password field comes back grey from the browser pane's screenshot, so check Sign in and Setup 2 from a copy with `type="text"` inputs, and delete the copy.

## Measure a page

Open `design/<Page>.dc.html` in the browser pane. Each navigate opens a new tab, and a size set with the resize tool applies to that tab only, so set it again: 1440 wide and 700 high. Read `document.documentElement.scrollHeight`. A tab taller than the page reports its own height, which is why the tab is only 700 high. Put the number in `src/heights.json`, rebuild, and look for clipping. The phone and tablet boards are 390 and 820 wide: a tab under 768 wide makes the pane act as a phone, and a page with no viewport tag is then laid out at 980 px and scaled down, so those boards carry one. Their width is the fifth item of their line in `PAGES`: elements with hidden overflow whose scroll size is larger than their client size.

## Update the artifact

The canvas is the artifact `3c25b0e0-c27c-4cf4-8cb4-d6612280278c` (its link is private to the maintainer). It is made from the Design type, so only files under `project/` can change.

1. Rebuild with `python3 docs/mockup/src/build.py`.
2. List the artifact's files. The list gives each file's size and sha256. Send only the files that differ from `design/`, as `project/<name>`, in one patch publish. `project/canvas.json` goes with them when a board is added.
3. List the files again and compare the sha256 of every file you sent with `shasum -a 256` of the local copy. They must be identical. The version id in the list can be newer than the one the publish returned, because the platform also updates the type's own files.

Say "updated", never "published": the artifact stays private to the owner until Rohan shares it.

## Superseded

`docs/archive/mockup-v1/` holds the first static mockup (CSS only, one long page).
