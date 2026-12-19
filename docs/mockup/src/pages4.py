"""StarWalk CA, Audit log, Keys and access, Node policy, and the screen map."""
from kit import *
from parts import *


# ------------------------------------------------------------------ CA
def expiry_row(name, node, days, st):
    today = 16.0
    if st == 'bad':
        bar = div(f'position:absolute;left:6%;width:10%;top:6px;height:8px;border-radius:2px;background:{RED}')
        right = span(f'font:500 12px {MONO};color:{RED}', 'expired 2 d')
    else:
        w = min(days, 120) / 120.0 * (100 - today)
        if st == 'soon':
            style = f'background:repeating-linear-gradient(135deg,{FG} 0 1px,transparent 1px 3px);box-shadow:inset 0 0 0 1px {FG}'
        elif st == 'off':
            style = f'border:1px dashed {DIM};box-sizing:border-box'
        else:
            style = f'background:{LINE3}'
        bar = div(f'position:absolute;left:{today}%;width:{w:.1f}%;top:6px;height:8px;border-radius:2px;{style}')
        right = span(f'font:500 12px {MONO};color:{FG if st == "soon" else MUT}', f'{days} d' if days < 100 else f'{days} d')
    marks = div(f'position:absolute;left:{today}%;top:0;bottom:0;border-left:1px solid {LINE3}') + div(f'position:absolute;left:{today + 30 / 120.0 * (100 - today):.1f}%;top:0;bottom:0;border-left:1px dashed {LINE2}')
    return div(f'display:flex;align-items:center;gap:16px;padding:9px 0;border-top:1px solid {LINE}',
               div('flex:0 0 190px;min-width:0', div('font-size:13px;font-weight:500', name), div(f'font:400 11px {MONO};color:{DIM}', node)),
               div('flex:1;position:relative;height:20px;min-width:120px', marks, bar), div('flex:0 0 84px;text-align:right', right))


def ca():
    head = page_head('StarWalk CA', 'The CA stays on its own host and only ever connects out. This page shows its latest signed snapshot and asks it for changes through proposals.',
                     [pill('Snapshot 4812 · 42 s old · signature verified', 'ok', True, 'height:34px;padding:0 14px'), btn('Request a certificate', 'pri', 'plus', href='Proposals.dc.html')], over='Trust')
    k = div('display:flex;flex-wrap:wrap;gap:16px',
            kpi('Certificates', '38', 'in the CA', 'shield', segbar([(31, 'ok'), (7, 'run')]), '31 internal · 7 public', delta('+0', 'mute')),
            kpi('Expired', '1', 'certificate', 'warn', '', 'web.example.com on web-1', delta('2 days', 'bad'), vcolor=RED),
            kpi('Ending within 30 days', '3', 'certificates', 'clock', tickstrip(16, marks=(3, 7, 12), red=()), 'next: api.example.com, 6 d', delta('renewing', 'ok')),
            kpi('Snapshot', '42', 'seconds old', 'refresh', '', 'export key 7f3a…c21e', delta('verified', 'ok')))
    rows = [('web.example.com', 'web-1 · ACME', -2, 'bad'), ('api.example.com', 'app-1 · ACME', 6, 'soon'), ('edge.example.com', 'edge-1 · ACME', 13, 'soon'), ('mail.example.com', 'app-2 · ACME', 24, 'soon'),
            ('db-1.internal', 'db-1 · StarWalk CA', 41, 'ok'), ('docs.example.com', 'edge-1 · ACME', 61, 'ok'), ('edge-2.internal', 'edge-2 · server silent', 63, 'off'),
            ('web-2.internal', 'web-2 · StarWalk CA', 78, 'ok'), ('static.example.com', 'web-2 · ACME', 88, 'ok')]
    axis = div(f'display:flex;align-items:center;gap:16px;padding-bottom:8px;font:400 11px {MONO};color:{DIM}', div('flex:0 0 190px', 'Certificate'),
               div('flex:1;position:relative;height:14px;min-width:120px', span('position:absolute;left:16%;transform:translateX(-50%)', 'today'), span('position:absolute;left:37%;transform:translateX(-50%)', '+30 d'),
                   span('position:absolute;left:58%;transform:translateX(-50%)', '+60 d'), span('position:absolute;left:79%;transform:translateX(-50%)', '+90 d'), span('position:absolute;right:0', '+120 d')), div('flex:0 0 84px'))
    tl = card(div('', axis, *[expiry_row(*r) for r in rows]), 'Expiry timeline', 'The next nine of 38. Hatched means inside 30 days.', 'clock', flex='3 1 560px')
    rings = div('display:flex;gap:24px;flex-wrap:wrap',
                *[div('display:flex;align-items:center;gap:14px', ring(p, 64, 4, FG, ''), div('', div(f'font-size:12px;color:{DIM}', t), div(f'font:500 18px {MONO}', v), div(f'font-size:12px;color:{DIM}', e)))
                  for p, t, v, e in [(82, 'Root', '8 y 2 m', 'ends 2 Mar 2035'), (51, 'Intermediate', '1 y 6 m', 'ends 30 Jun 2028')]])
    pki = card(div('', rings, div('margin-top:16px', kv([('Signing', 'intermediate, online'), ('Root key', 'sealed, offline'), ('HA standby', 'in sync 2 min ago'), ('Export key', mono('7f3a…c21e', FG))], 100))),
               'Root and intermediate', 'Lifetime left', 'lock', flex='2 1 340px')
    cells = ''.join(span(f'display:flex;align-items:center;justify-content:center;height:26px;border-radius:5px;border:1px solid {LINE2};color:{GREEN}', icon('check', 14, None, 2.4)) if i < 11
                    else span(f'display:flex;align-items:center;justify-content:center;height:26px;border-radius:5px;border:1px dashed {AMBER};color:{AMBER}', icon('warn', 13, None, 2)) for i in range(12))
    doctor = card(div('', div('display:flex;align-items:baseline;gap:12px;margin-bottom:12px', span('font-size:22px;font-weight:600;letter-spacing:.06em', 'WARN'), span(f'color:{MUT};font-size:13px', '11 passed · 1 warning · 0 failed')),
                      div('display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:4px;margin-bottom:14px', cells),
                      kv([('node.reachable', span(f'color:{AMBER}', 'edge-2 not seen for 14 min')), ('ca.expiry', 'root and intermediate over 90 days'), ('ha.sync', 'standby within 2 min')], 112)),
                  'Doctor', 'As reported by the CA', 'pulse', flex='1 1 340px')
    row = div('display:flex;flex-wrap:wrap;gap:16px;align-items:stretch', tl, pki)
    routes = card_flush(table(['Route', 'Domain', 'Proxy', 'App', 'Status'], [
        [span('font-weight:500', 'public-web'), mono('web.example.com', MUT), mono('edge-1', MUT), mono('web-1, web-2', MUT), pill('Active', 'ok')],
        [span('font-weight:500', 'api'), mono('api.example.com', MUT), mono('edge-1', MUT), mono('app-1', MUT), pill('Active', 'ok')],
        [span('font-weight:500', 'mail'), mono('mail.example.com', MUT), mono('edge-1', MUT), mono('app-2', MUT), pill('Active', 'ok')],
        [span('font-weight:500', 'metrics'), mono('grafana.internal', MUT), mono('edge-1', MUT), mono('app-2', MUT), pill('New', 'info')]],
        [14, 28, 16, 24, 18]), 'mTLS routes', 'Proxy and app each check the other by name', 'link', flex='2 1 520px')
    row3 = div('display:flex;flex-wrap:wrap;gap:16px;align-items:stretch', doctor, routes)
    return shell('ca', [crumb('example-org'), crumb('StarWalk CA', False)], [head, k, row, row3])


# ------------------------------------------------------------------ Audit
def audit():
    head = page_head('Audit log', 'Every change, with the signatures and receipts that went with it. Each entry is chained to the one before, so an edit anywhere shows.',
                     [btn('Export', 'sec', 'download')], over='Trust')
    banner = div(f'display:flex;flex-wrap:wrap;align-items:center;gap:20px;background:{SURF};border:1px solid {LINE};border-radius:12px;padding:18px 20px',
                 div(f'width:40px;height:40px;border-radius:10px;border:1px solid {rgba(GREEN, .35)};background:{rgba(GREEN, .1)};color:{GREEN};display:flex;align-items:center;justify-content:center;flex:none', icon('shield', 20)),
                 div('flex:1 1 280px;min-width:0', div('font-size:15px;font-weight:600', 'Chain verified at 14:16 UTC'), div(f'font-size:13px;color:{MUT};margin-top:2px', 'Checked by Horizon and by each server it reports to. Nothing here can be edited in place.')),
                 div('display:flex;flex-wrap:wrap;gap:28px', *[div('', div(f'font-size:12px;color:{DIM}', a), div(f'font:500 14px {MONO}', b)) for a, b in [('Entries', '2,481'), ('Log head', '8c1e…a07'), ('First entry', '3 Nov 2026')]]))
    tools = div('display:flex;flex-wrap:wrap;gap:10px;align-items:center', seg([('Everything', True), ('Changes', False), ('Signatures', False), ('Server reports', False)]), div('flex:1 1 200px'), searchbox('Search the log', 260), btn('Filter', 'sec', 'filter'))
    who = lambda ic_, n: div('display:flex;align-items:center;gap:8px', icon(ic_, 15, DIM), span('font-weight:500', n))
    rows = [
        [span(f'font:400 12px {MONO};color:{DIM}', '14:15'), who('key', 'admin-dev'), 'Signed the deploy of shop-api to app-1, 1 of 2', receipt('touch confirmed'), mono('e91c…4b2', DIM)],
        [span(f'font:400 12px {MONO};color:{DIM}', '14:14'), who('server', 'web-2'), 'Started the deploy of shop-web v143 after checking 2 of 2 signatures', receipt('verified on the server'), mono('4b2f…91c', DIM)],
        [span(f'font:400 12px {MONO};color:{DIM}', '14:11'), who('key', 'admin-dev'), 'Signed the deploy of shop-web v143 to web-2, 2 of 2', receipt('touch confirmed'), mono('a10d…c77', DIM)],
        [span(f'font:400 12px {MONO};color:{DIM}', '14:10'), who('key', 'admin-lead'), 'Signed the deploy of shop-web v143 to web-2, 1 of 2', receipt('touch confirmed'), mono('c77e…05a', DIM)],
        [span(f'font:400 12px {MONO};color:{DIM}', '14:07'), who('key', 'admin-dev'), 'Proposed the deploy of shop-api v58 to app-1', receipt('request 7k2f9qxm', 'mute'), mono('05a9…3e1', DIM)],
        [span(f'font:400 12px {MONO};color:{DIM}', '13:42'), who('server', 'app-2'), 'grafana reached its memory limit and restarted, the third time in an hour', receipt('agent report', 'mute'), mono('3e1b…f40', DIM)],
        [span(f'font:400 12px {MONO};color:{DIM}', '13:24'), who('key', 'admin-ops'), 'Proposed a new DATABASE_URL for shop-worker, sealed to app-2', receipt('ciphertext only', 'mute'), mono('f40c…2d8', DIM)],
        [span(f'font:400 12px {MONO};color:{DIM}', '12:06'), who('cube', 'build-1'), 'Deployed shop-web v144 to staging, a build identity app-2 trusts for staging', receipt('auto by policy', 'mute'), mono('2d8a…b13', DIM)],
        [span(f'font:400 12px {MONO};color:{DIM}', '09:41'), who('server', 'edge-1'), 'Rolled back docs v10. The health check returned 502 and v9 was restored', receipt('rolled back by the server', 'rb'), mono('b13e…77c', DIM)],
    ]
    tbl = card_flush(table(['Time', 'Actor', 'What happened', 'Receipt', 'Entry'], rows, [7, 15, 46, 20, 12]), 'Today', 'Fri 18 December, UTC', 'log')
    return shell('audit', [crumb('example-org'), crumb('Audit log', False)], [head, banner, tools, tbl])


# ------------------------------------------------------------------ Keys
def keys():
    head = page_head('Keys and access', 'People sign changes with hardware keys. What each key may sign is set in the policy of each server, not here.',
                     [btn('Add a person', 'pri', 'plus', href='AddPerson.dc.html')], over='Trust')

    def prow(av, name, role, key, certp, certl, scope, last, you=False):
        return [div('display:flex;align-items:center;gap:12px', avatar(av, 30), div('', div('font-weight:500', name + (' (you)' if you else '')), div(f'font-size:12px;color:{DIM}', role))),
                mono(key, MUT), div('display:flex;align-items:center;gap:10px', ring(certp, 28, 3, AMBER if certp < 15 else FG, ''), span(f'font:400 12px {MONO};color:{AMBER if certp < 15 else MUT}', certl)),
                span(f'color:{MUT}', scope), span(f'color:{DIM}', last)]
    ppl = card_flush(table(['Person', 'Hardware key', 'Client certificate', 'Scope', 'Last signature'], [
        prow('AO', 'admin-ops', 'Admin', 'sk-ed25519 …e4b1', 2, '6 d left', 'shop, docs, internal', 'yesterday 17:40', True),
        prow('AL', 'admin-lead', 'Admin', 'sk-ed25519 …58d0', 78, '286 d left', 'all projects', 'today 14:10'),
        prow('AD', 'admin-dev', 'Operator', 'sk-ed25519 …a1c4', 3, '12 d left', 'shop, docs', 'today 14:15'),
        prow('VA', 'viewer-audit', 'Auditor', 'no signing key', 91, '331 d left', 'view only', 'never')],
        [26, 18, 20, 20, 16]), 'People', '4 client certificates, 3 hardware keys', 'users')
    ok = lambda: span(f'display:inline-flex;align-items:center;gap:6px;color:{FG}', icon('key', 14), 'sign')
    pr = lambda: span(f'display:inline-flex;align-items:center;gap:6px;color:{MUT}', icon('edit', 14), 'propose')
    vw = lambda: span(f'display:inline-flex;align-items:center;gap:6px;color:{DIM}', icon('eye', 14), 'view')
    mat = card_flush(table(['', 'shop · production', 'shop · staging', 'docs · production', 'internal · production'], [
        [span('font-weight:500', 'admin-ops'), ok(), ok(), ok(), ok()], [span('font-weight:500', 'admin-lead'), ok(), ok(), ok(), ok()],
        [span('font-weight:500', 'admin-dev'), ok(), ok(), ok(), pr()], [span('font-weight:500', 'viewer-audit'), vw(), vw(), vw(), vw()]], [20, 20, 20, 20, 20]),
        'What each person may do', 'As the servers report their policy · production needs 2 signers, staging 1', 'sliders', flex='3 1 560px')
    how = card(div('display:flex;flex-direction:column;gap:14px',
                   *[div('display:flex;gap:12px', div(f'width:22px;height:22px;border-radius:50%;border:1px solid {LINE3};display:flex;align-items:center;justify-content:center;font:500 11px {MONO};color:{MUT};flex:none', str(i)),
                         div('', div('font-size:13px;font-weight:500', t), div(f'font-size:12px;color:{DIM}', s)))
                     for i, (t, s) in enumerate([('A key lives with a person', 'A hardware key never leaves their hands. Signing needs a touch.'), ('The server holds the rules', 'Each server lists which keys may sign for which apps.'),
                                                 ('This page only shows it', 'It cannot add a key to any server. Only root on that server can.')], 1)]),
               'How it fits together', None, 'key', flex='2 1 300px')
    row = div('display:flex;flex-wrap:wrap;gap:16px;align-items:stretch', mat, how)
    return shell('keys', [crumb('example-org'), crumb('Keys and access', False)], [head, tabs([('Signing keys', None, True, None), ('People and access', '6', False, 'People.dc.html')]), ppl, row])


# ------------------------------------------------------------------ Policy
def policy():
    head = page_head('Node policy', 'Each server decides for itself what it will run and who may sign for it. The policy is a file only root on that server can edit.',
                     [btn('Compare servers', 'sec')], over='Trust')

    def r(n, v, prod, stg, reg, mem, powers, ch):
        return [div('display:flex;align-items:center;gap:10px', icon('server', 15, DIM), span('font-weight:500', n)), mono(v, FG if v == 'v7' else DIM), span('', prod), span('', stg), mono(reg, MUT), mono(mem, MUT), powers, span(f'color:{DIM}', ch)]
    none = span(f'display:inline-flex;align-items:center;gap:6px;color:{MUT}', icon('check', 13, GREEN, 2.4), 'none on')
    rows = [r('edge-1', 'v7', '2 signers', '1 signer', 'registry.example.com', '4 GB', none, '12 d ago'), r('web-1', 'v7', '2 signers', '1 signer', 'registry.example.com', '4 GB', none, '12 d ago'),
            r('web-2', 'v7', '2 signers', '1 signer', 'registry.example.com', '4 GB', none, '12 d ago'), r('app-1', 'v7', '2 signers', '1 signer', 'registry.example.com', '8 GB', none, '12 d ago'),
            r('app-2', 'v7', '2 signers', '1 signer', 'registry.example.com', '8 GB', none, '12 d ago'), r('db-1', 'v7', '2 signers', '1 signer', 'registry.example.com', '16 GB', none, '30 d ago'),
            r('edge-2', 'unknown', span(f'color:{DIM}', 'unknown'), span(f'color:{DIM}', 'unknown'), 'unknown', 'unknown', span(f'color:{DIM}', 'unknown'), 'silent 14 min')]
    tbl = card_flush(table(['Server', 'Version', 'Production', 'Staging', 'Registry', 'Memory, all apps', 'Opt-in powers', 'Changed'], rows, [11, 9, 11, 10, 20, 14, 13, 12], pad='9px 16px'),
                     'Policy across the fleet', 'Reported by each server', 'sliders')

    def L(n, text, c=MUT):
        return div('display:flex;gap:16px', span(f'flex:0 0 22px;text-align:right;color:{LINE3}', str(n)), span(f'white-space:pre;color:{c}', text))
    k = lambda s: f'<span style="color:{FG}">{s}</span>'
    d = lambda s: f'<span style="color:{DIM}">{s}</span>'
    lines = [(1, d('# /etc/starwalk-node/policy · version 7 · owner root · mode 0644')), (2, '[signers]'),
             (3, k('admin-lead') + '  = sk-ed25519 …58d0   scope = shop/*, docs/*'), (4, k('admin-dev') + '   = sk-ed25519 …a1c4   scope = shop/*, docs/*'), (5, k('admin-ops') + '   = sk-ed25519 …e4b1   scope = shop/*, docs/*, internal/*'),
             (6, '[environments]'), (7, k('production') + ' = require 2 signers'), (8, k('staging') + '    = require 1 signer'), (9, '[images]'),
             (10, k('registry') + '  = registry.example.com'), (11, k('by_digest') + ' = true'), (12, k('builders') + '  = build-1   ' + d('# may deploy to staging only')),
             (13, '[limits]'), (14, k('memory_per_app') + ' = 512M'), (15, k('rootless') + '       = true'), (16, k('host_paths') + '     = none'),
             (17, '[powers]'), (18, k('allow_config') + '      = no'), (19, k('allow_self_update') + ' = no')]
    code = div(f'background:{BG};border:1px solid {LINE2};border-radius:10px;padding:14px 16px;font:400 12.5px/1.75 {MONO};overflow-x:auto', *[L(n, t) for n, t in lines])
    viewer = card(div('', code, div(f'margin-top:14px;display:flex;align-items:center;gap:8px;font-size:12px;color:{DIM}', icon('lock', 13), 'Read only here. Changing it needs root on app-1, never a request from Horizon.')),
                  'Policy file on app-1', 'The text the server enforces', 'file', right=btn('Download', 'sec', 'download'), flex='3 1 560px')
    explain = card(div('display:flex;flex-direction:column;gap:14px',
                       *[div('', div('font-size:13px;font-weight:600', t), div(f'font-size:13px;color:{MUT};margin-top:2px', s)) for t, s in [
                           ('Read', 'Horizon may ask for status and bounded logs.'), ('Routine', 'Restart an app, only where this file says so.'),
                           ('Change', 'Deploys, secrets, restores: a signed proposal, checked against the file.'), ('Owner', 'The file itself, limits and powers: only root on the server.')]]),
                   'Four classes of action', None, 'layers', flex='2 1 300px')
    row = div('display:flex;flex-wrap:wrap;gap:16px;align-items:flex-start', viewer, explain)
    return shell('policy', [crumb('example-org'), crumb('Node policy', False)], [head, tbl, row])


# ------------------------------------------------------------------ Screen map (a diagram: separate placed elements)
_arrow_id = [0]


def hline(x, y, n, head=False, label=''):
    c = FG if head else LINE3
    if head:
        _arrow_id[0] += 1
        mid = 'dc-arrow-head-filled-%d' % _arrow_id[0]
        defs = f'<defs><marker id="{mid}" orient="auto" markerWidth="5" markerHeight="5" refX="2" refY="2" overflow="visible"><path d="M0 0 L4 2 L0 4 Z" fill="{c}" stroke="none" style="stroke:none;fill:{c};fill:context-stroke"/></marker></defs>'
        path = f'<path d="M 0 4 L {n - 4} 4" marker-end="url(#{mid})"></path>'
        role = f'role="img" aria-label="{label}"'
    else:
        defs = ''
        path = f'<path d="M 0 4 L {n} 4"></path>'
        role = 'aria-hidden="true"'
    return (f'<svg {role} width="{n}" height="8" viewBox="0 0 {n} 8" preserveAspectRatio="none" style="position:absolute;left:{x}px;top:{y - 4}px;width:{n}px;height:8px;overflow:visible;fill:none;stroke:{c};stroke-width:2;stroke-linecap:round;stroke-linejoin:round">{defs}{path}</svg>')


def vline(x, y, n):
    return (f'<svg aria-hidden="true" width="8" height="{n}" viewBox="0 0 8 {n}" preserveAspectRatio="none" style="position:absolute;left:{x - 4}px;top:{y}px;width:8px;height:{n}px;overflow:visible;fill:none;stroke:{LINE3};stroke-width:2;stroke-linecap:round"><path d="M 4 0 L 4 {n}"></path></svg>')


def mcard(x, y, w, h, ic, title, sub, href=None, strong=False):
    st = (f'position:absolute;left:{x}px;top:{y}px;width:{w}px;height:{h}px;box-sizing:border-box;padding:8px 14px;display:flex;align-items:center;gap:10px;'
          f'background:{SURF2 if strong else SURF};border:1px solid {LINE3 if strong else LINE2};border-radius:10px;color:{FG};text-decoration:none;font-size:14px;line-height:1.35')
    inner = icon(ic, 16, FG if strong else DIM) + span('', f'<b style="font-weight:600">{title}</b><br><span style="font-size:12px;color:{DIM}">{sub}</span>')
    if href:
        return el('a', st, inner, href=href, cls='nv')
    return el('div', st, inner)


def jcard(x, y, w, h, tag, title, sub, href, strong=False):
    st = (f'position:absolute;left:{x}px;top:{y}px;width:{w}px;height:{h}px;box-sizing:border-box;padding:10px 12px;display:flex;flex-direction:column;justify-content:center;gap:2px;'
          f'background:{SURF2 if strong else SURF};border:1px solid {LINE3 if strong else LINE2};border-radius:10px;color:{FG};text-decoration:none;line-height:1.3')
    inner = (f'<span style="font:500 10px {MONO};letter-spacing:.1em;color:{DIM}">{tag}</span>'
             f'<b style="font-size:14px;font-weight:600">{title}</b><span style="font-size:12px;color:{DIM}">{sub}</span>')
    return el('a', st, inner, href=href, cls='nv')


def screen_map():
    out = ''
    X0, LW, LG = 64, 236, 33
    lanes = [
        ('Home and proposals', '2 pages', [('home', 'Home', 'command centre', 'Main'), ('inbox', 'Proposals', 'queue, one in detail', 'Proposals')]),
        ('Projects to resource', '5 pages', [('grid', 'Projects', 'deploys and cards', 'Projects'), ('plus', 'New resource', 'what you can propose', 'NewResource'),
                                             ('cube', 'App overview', 'shop-api and its menu', 'App'), ('upload', 'Deployments', 'tab of the app', 'AppDeployments'), ('lock', 'Environment', 'sealed secrets', 'AppEnv')]),
        ('Servers and the map', '3 pages', [('server', 'Servers', 'star chart and table', 'Servers'), ('cpu', 'Server detail', 'agent session, policy', 'Server'), ('plus', 'Add a server', 'one command, from you', 'AddServer')]),
        ('Monitor, CA and trust', '5 pages', [('pulse', 'Monitor', 'latency, load, anomalies', 'Monitor'), ('shield', 'StarWalk CA', 'certs, doctor, routes', 'CA'), ('log', 'Audit log', 'hash-chained history', 'Audit'),
                                              ('key', 'Keys and access', 'signing keys, scope', 'Keys'), ('sliders', 'Node policy', 'what each server allows', 'Policy')]),
        ('People and sign in', '4 pages', [('lock', 'Sign in', 'certificate, then login', 'SignIn'), ('users', 'People and roles', 'logins, packages', 'People'), ('plus', 'Add person', 'package and code', 'AddPerson'), ('key', 'Manage person', 'package, password, revoke', 'ManagePerson')]),
    ]
    # lines first, then cards, then labels (paint order)
    for li, (name, count, items) in enumerate(lanes):
        lx = X0 + li * (LW + LG)
        last_cy = 264 + (len(items) - 1) * 80 + 28
        out += vline(lx + 14, 232, last_cy - 232)
        for i in range(len(items)):
            out += hline(lx + 14, 264 + i * 80 + 28, 14)
    for li, (name, count, items) in enumerate(lanes):
        lx = X0 + li * (LW + LG)
        out += mcard(lx, 168, LW, 64, 'star', name, count, None, True)
        for i, (ic, t, s, f) in enumerate(items):
            out += mcard(lx + 28, 264 + i * 80, LW - 28, 56, ic, t, s, f + '.dc.html')
    # the change road
    steps = [('edit', 'Propose', 'from any page, any change', 'Proposals'), ('key', 'Sign', 'terminal, hardware key, a touch', None), ('shield', 'Verify', 'the server checks policy v7', None),
             ('play', 'Apply', 'rootless, by digest', None), ('pulse', 'Check', 'a failed check rolls back', None)]
    names = ['Propose', 'Sign', 'Verify', 'Apply', 'Check']
    for i in range(4):
        x0 = 64 + i * 274 + 216
        out += hline(x0, 818, 57, True, 'From %s to %s' % (names[i], names[i + 1]))
    for i, (ic, t, s, f) in enumerate(steps):
        out += mcard(64 + i * 274, 776, 216, 84, ic, t, s, (f + '.dc.html') if f else None, i == 1)
    # the first run
    jsteps = [('SERVER', 'Install', 'server, then tunnel', 'Install'), ('SETUP 1', 'Organisation', 'name, what you need', 'Setup1'), ('SETUP 2', 'Login', 'the second layer', 'Setup2'),
              ('SETUP 3', 'Address', 'ports and firewall', 'Setup3'), ('SETUP 4', 'Where apps run', 'one machine or two', 'Setup4'), ('SETUP 5', 'Access package', 'certificate and key', 'Setup5'),
              ('SETUP 6', 'Test and finish', 'setup closes', 'Setup6'), ('HORIZON', 'First run home', 'your first deploy', 'FirstRun')]
    cw, cg, jy = 150, 16, 1000
    for i in range(len(jsteps) - 1):
        out += hline(X0 + i * (cw + cg) + cw, jy + 42, cg, True, 'From %s to %s' % (jsteps[i][1], jsteps[i + 1][1]))
    for i, (tag, t, s, f) in enumerate(jsteps):
        out += jcard(X0 + i * (cw + cg), jy, cw, 84, tag, t, s, f + '.dc.html', i in (0, 6))
    out += div('position:absolute;left:64px;top:48px;font-size:32px;font-weight:600;letter-spacing:-.035em;line-height:1.15', 'StarWalk platform, screen by screen')
    out += div(f'position:absolute;left:64px;top:96px;width:900px;font-size:15px;color:{MUT}', 'Five areas and the first run, twenty seven screens and this map. Every card opens its page when you play the design.')
    out += div('position:absolute;left:64px;top:700px;font-size:20px;font-weight:600;letter-spacing:-.02em', 'Every change travels the same road')
    out += div(f'position:absolute;left:64px;top:732px;width:1000px;font-size:14px;color:{MUT}', 'A button that would run something on a server only creates a proposal. The server acts after enough keys have signed and its own policy agrees.')
    out += div('position:absolute;left:64px;top:920px;font-size:20px;font-weight:600;letter-spacing:-.02em', 'First run, from install to the first deploy')
    out += div(f'position:absolute;left:64px;top:952px;width:1100px;font-size:14px;color:{MUT}', 'One installer and one link. Setup is reached through an SSH tunnel, never on the network, and it closes when you finish it.')
    root = div(f'position:relative;width:1440px;height:1140px;background:{BG};color:{FG};font-family:{SANS};overflow:hidden', out)
    return root


PAGES = [
    ('CA', 'StarWalk CA', ca, 1200),
    ('Audit', 'Audit log', audit, 1000),
    ('Keys', 'Keys and access', keys, 1000),
    ('Policy', 'Node policy', policy, 1100),
    ('Map', 'Screen map', screen_map, 1140),
]
