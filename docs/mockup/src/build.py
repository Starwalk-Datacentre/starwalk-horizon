"""Build the StarWalk platform UI canvas files.

Usage: python3 build.py            writes ../design/*.dc.html and canvas.json
The same files are what gets published as the Design artifact (under project/).
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(__file__))
from kit import document
import pages1

OUT = os.path.join(os.path.dirname(__file__), '..', 'design')

# file, title, builder, frame height (measured in the browser, over-tall beats clipped)
PAGES = [
    ('Main', 'Home', pages1.home, 1000),
    ('Proposals', 'Proposals', pages1.proposals, 1000),
]
for mod in ('pages2', 'pages3', 'pages4', 'pages5', 'pages6', 'pages7', 'pages8', 'pages9'):
    PAGES += __import__(mod).PAGES

HEIGHTS = {}
FINAL = {}
WIDTH = {}
hp = os.path.join(os.path.dirname(__file__), 'heights.json')
if os.path.exists(hp):
    HEIGHTS = json.load(open(hp))

def main():
    os.makedirs(OUT, exist_ok=True)
    only = sys.argv[1:]
    for entry in PAGES:
        f, title, fn, h = entry[:4]
        w = entry[4] if len(entry) > 4 else 1440
        if only and f not in only:
            continue
        h = (HEIGHTS[f] + 80) if f in HEIGHTS else h
        FINAL[f] = h
        WIDTH[f] = w
        root = fn()
        with open(os.path.join(OUT, f + '.dc.html'), 'w', encoding='utf-8') as fh:
            fh.write(document(title, root, h, w))
        print('wrote', f + '.dc.html', len(root), 'chars root')

def canvas():
    """project/canvas.json: a map of the platform, one row per area. Boards may be narrower than 1440."""
    titles = {e[0]: e[1] for e in PAGES}
    rows = [(None, ['Map']), ('Home and proposals', ['Main', 'Proposals']), ('Projects to resource', ['Projects', 'NewResource', 'App', 'AppDeployments', 'AppEnv']),
            ('Servers and the map', ['Servers', 'Server', 'AddServer']), ('Monitor, CA and trust', ['Monitor', 'CA', 'Audit', 'Keys', 'Policy']),
            ('People and sign in', ['SignIn', 'People', 'AddPerson', 'ManagePerson']),
            ('First run, part 1: the install, then setup steps 1 to 3', ['Install', 'Setup1', 'Setup2', 'Setup3']),
            ('First run, part 2: setup steps 4 to 6, then the first home', ['Setup4', 'Setup5', 'Setup6', 'FirstRun']),
            ('Forms and confirmations', ['ProposeDeploy', 'ProposeRemove', 'RemoveServer', 'Renew']),
            ('When sign in goes wrong', ['SignInProblems', 'ActivationProblems']),
            ('When setup stops', ['SetupRefused', 'SetupGoLive']),
            ('Errors and empty pages', ['ErrorPages', 'EmptyStates']),
            ('Phone and tablet', ['PhoneSignIn', 'PhoneHome', 'PhoneMenu', 'PhoneProposal', 'PhoneServers', 'TabletProposals'])]
    boards, notes, order = {}, {}, []
    y = 0
    for ri, (label, files) in enumerate(rows):
        total = sum(WIDTH.get(f, 1440) for f in files) + 80 * (len(files) - 1)
        if label:
            notes['row%d' % ri] = {'kind': 'title1', 'x': 0, 'y': y - 250, 'text': label, 'maxW': max(total, 1440)}
        x = 0
        for f in files:
            w = WIDTH.get(f, 1440)
            b = {'x': x, 'y': y, 'w': w, 'h': FINAL.get(f, 1000), 'title': titles[f], 'is_interactive': True}
            if f != 'Map' and w == 1440:
                b['expand'] = 'fill'
            boards[f + '.dc.html'] = b
            x += w + 80
        y += max(FINAL.get(f, 1000) for f in files) + 120 + 250
    sticky = [
        'Look: a black ground, white actions, hairline borders and Geist type. Colour appears only for state (green, amber, red) and for data (chart lines).',
        'Approvals: any button that would run something on a server creates a proposal. Signing happens in the terminal with a hardware key, so a taken Horizon cannot sign for you.',
        'Left out on purpose: a browser terminal, free form commands, and any field that takes a secret value. Secrets are sealed in the terminal.',
        'First run: one installer and one link. Setup is reached through an SSH tunnel, never on the network, and it closes when you finish it.',
        'Single machine mode: Horizon and your apps may share one server for trying it out. The narrower claim is said on screen.',
        'Play the design and use the sidebar to move between the pages.',
        'Forms: a proposal form makes a proposal and nothing more. Removing a server only takes its access away, so it needs no hardware key.',
        'When it goes wrong: every refusal says what to do next. A wrong password always gets the same message. Errors show a code and fixed words, never text from outside.',
        'Narrow widths: 1200 and up as drawn. Tablet, 700 to 1199: the menu shrinks to icons. Phone, under 700: a top bar, one column, tables as cards, controls 44 px high, and a menu that opens as a drawer with no script.',
    ]
    for i, t in enumerate(sticky):
        notes['n%d' % i] = {'x': 1520 + (i % 3) * 500, 'y': (i // 3) * 380, 'w': 460, 'text': t, 'size': 'm', 'fill': 'gray'}
    order = ['Main.dc.html'] + [k for k in boards if k != 'Main.dc.html']
    doc = {'v': 3, 'createdOnFiles': {'v': 1, 'at': '2026-12-18T14:30:00Z'}, 'title': 'StarWalk platform UI', 'launch': {'view': 'canvas'}, 'pages': [],
           'boards': boards, 'order': order, 'notes': notes, 'designSystems': []}
    with open(os.path.join(OUT, 'canvas.json'), 'w', encoding='utf-8') as fh:
        json.dump(doc, fh, indent=1)
    print('wrote canvas.json', len(boards), 'boards')


if __name__ == '__main__':
    main()
    if len(sys.argv) == 1:
        canvas()
