"""Screens the first design pass left out, part 4: the same pages on a phone (390 wide) and a tablet (820 wide).
The rules these boards draw:
  Wide, 1200 and up: as drawn on the other boards.
  Tablet, 700 to 1199: the menu shrinks to a rail of icons, a second column goes under the first when it does not fit.
  Phone, under 700: a top bar with a menu button, one column, tables become lists of cards, the trust bar becomes two lines,
  every control at least 44 px high. The menu is a drawer: a details element, so it needs no script.
Made up names only. No script anywhere."""
from kit import *
from parts import *
from forms import *
from pages1 import plist_item
from pages7 import cert_row2, banner


# ------------------------------------------------------------------ the phone shell
def p_top(title, back=None):
    if back:
        left = el('a', f'display:flex;align-items:center;gap:2px;height:44px;color:{MUT};font-size:14px;text-decoration:none',
                  [icon('chevr', 18, None, 1.6, 'transform:rotate(180deg);'), back], href='#', cls='lk')
        mid = ''
    else:
        left = ibtn('panel', 'Menu', 'width:44px;height:44px;')
        mid = span('font-size:16px;font-weight:600;letter-spacing:-.01em', title)
    return el('header', f'position:sticky;top:0;z-index:5;display:flex;align-items:center;gap:8px;height:60px;box-sizing:border-box;padding:0 12px;border-bottom:1px solid {LINE};background:{BG}',
              [left, mid, div('margin-left:auto;display:flex;align-items:center;gap:6px', ibtn('bell', 'Notifications', 'width:44px;height:44px;border-color:transparent;background:transparent'), avatar('AO', 32))])


def p_status():
    def it(c, k, v):
        return span('display:inline-flex;align-items:center;gap:6px;white-space:nowrap', span(f'width:6px;height:6px;border-radius:50%;background:{c}'), span(f'color:{DIM}', k), span(f'color:{FG}', v))
    return el('footer', f'margin-top:auto;padding:14px 16px 22px;border-top:1px solid {LINE};display:flex;flex-direction:column;gap:8px;font:400 12px {MONO}',
              [div('display:flex;flex-wrap:wrap;gap:6px 16px', it(GREEN, 'mTLS', 'cert 6 d'), it(GREEN, 'Policy', 'v7'), it(AMBER, 'Agents', '6 of 7'), it(GREEN, 'Clocks', '2 s')),
               span(f'color:{DIM};line-height:1.5', 'View and propose here. Signing happens in your terminal.')])


def p_page(top, body, overlay=''):
    return div(f'width:100%;min-height:100vh;background:{BG};color:{FG};font-family:{SANS};font-size:14px;line-height:1.5;display:flex;flex-direction:column;position:relative;overflow:hidden;-webkit-font-smoothing:antialiased',
               top, div('padding:20px 16px 28px;display:flex;flex-direction:column;gap:16px', *body), p_status(), overlay)


def h1(t, sub=None, over=None):
    return div('', div(f'font:500 11px {MONO};letter-spacing:.08em;text-transform:uppercase;color:{DIM};margin-bottom:6px', over) if over else '',
               el('h1', 'margin:0;font-size:28px;line-height:1.15;font-weight:600;letter-spacing:-.035em', t),
               div(f'margin-top:8px;color:{MUT};font-size:14px;line-height:1.5', sub) if sub else '')


def tile(v, label, tone=None):
    c = TONE[tone] if tone else FG
    return div(f'background:{SURF};border:1px solid {LINE};border-radius:12px;padding:14px', div(f'font-size:26px;font-weight:600;letter-spacing:-.04em;line-height:1;color:{c}', v),
               div(f'font-size:12px;color:{DIM};margin-top:6px', label))


def srow(name, sub, p):
    return div(f'display:flex;align-items:center;gap:12px;min-height:56px;padding:8px 16px;border-top:1px solid {LINE}', icon('server', 16, DIM),
               div('flex:1;min-width:0', div('font-size:14px;font-weight:500', name), div(f'font:400 12px {MONO};color:{DIM}', sub)), p)


# ------------------------------------------------------------------ phone: sign in
def phone_sign_in():
    top = el('header', f'display:flex;align-items:center;gap:10px;height:60px;padding:0 16px;border-bottom:1px solid {LINE}', [logo(20), span(f'font:600 13px {MONO};letter-spacing:.3em', 'STARWALK')])
    card_ = div(f'background:{SURF};border:1px solid {LINE};border-radius:14px;padding:22px;display:flex;flex-direction:column;gap:16px',
                div('', el('h1', 'margin:0;font-size:24px;line-height:1.2;font-weight:600;letter-spacing:-.03em', 'Sign in'), div(f'margin-top:6px;color:{MUT};font-size:14px', 'Your certificate got you this far. Now prove it is you.')),
                cert_row2('admin-ops · example-org access CA · 363 days left'),
                f_input('Username', 'admin-ops', 'From your certificate.', mono_=True, h=44),
                f_input('Password', 'xxxxxxxxxxxxxxxx', typ='password', h=44),
                btn('Sign in', 'pri', x='width:100%;height:44px;'),
                div(f'font-size:12px;color:{DIM};line-height:1.5', 'Lost your certificate or your password? Ask an admin. There is no reset by email.'))

    def point(ic, t, s):
        return div('display:flex;gap:12px', span(f'color:{DIM};margin-top:2px;display:flex', icon(ic, 16)), div('', div('font-size:13px;font-weight:600', t), div(f'font-size:13px;color:{MUT};margin-top:2px', s)))
    pts = div(f'display:flex;flex-direction:column;gap:16px;padding-top:20px;border-top:1px solid {LINE}',
              point('lock', 'No certificate, no page', 'A browser without one is refused before it sees anything.'),
              point('key', 'A stolen certificate opens nothing', 'The login is still in the way, and it limits tries.'))
    foot = el('footer', f'margin-top:auto;padding:14px 16px 22px;border-top:1px solid {LINE};font:400 12px {MONO};color:{DIM};line-height:1.5', 'A session belongs to the certificate that opened it.')
    return div(f'width:100%;min-height:100vh;background:{BG};color:{FG};font-family:{SANS};font-size:14px;line-height:1.5;display:flex;flex-direction:column;-webkit-font-smoothing:antialiased',
               top, div('padding:20px 16px 28px;display:flex;flex-direction:column;gap:20px', card_, pts), foot)


# ------------------------------------------------------------------ phone: home, and the menu opened over it
def home_body():
    intro = h1('Home', 'Two proposals need your signature. One deploy is in flight. edge-2 has been silent for 14 minutes.', 'Friday 18 December · 14:16 UTC')
    tiles = div('display:grid;grid-template-columns:1fr 1fr;gap:10px', tile('2', 'Waiting for you'), tile('1', 'Deploy in flight'), tile('6 of 7', 'Servers reporting', 'warn'), tile('24', 'Applied this month'))
    need = card(div('display:flex;flex-direction:column', attn_item('inbox', 'info', 'Deploy shop-api to app-1', '1 of 2 signed · 50 min left'),
                    attn_item('lock', 'bad', 'DATABASE_URL for shop-worker', '0 of 2 signed · 7 min left'), attn_item('server', 'warn', 'edge-2 is silent', 'No report for 14 minutes')),
                'Needs you', None, 'bell', pad='16px')
    servers = card_flush(div('', srow('edge-1', '10.0.0.11 · 22% cpu', pill('Reporting', 'ok')), srow('web-1', '10.0.0.21 · 34% cpu', pill('Reporting', 'ok')),
                             srow('app-1', '10.0.0.31 · 22% cpu', pill('Reporting', 'ok')), srow('edge-2', '10.0.0.22 · no data', pill('Silent', 'warn'))),
                         'Servers', '7 servers', 'server', right=btn('All', 'ghost', rt='arrow', x='height:34px'))
    return [intro, tiles, need, servers]


def phone_home():
    return p_page(p_top('Home'), home_body())


def phone_menu():
    drawer = sidebar('home').replace('flex:0 0 248px', 'flex:1 1 auto')
    overlay = div('', div('position:absolute;left:0;top:0;right:0;bottom:0;background:rgba(0,0,0,.62);z-index:20'),
                  div(f'position:absolute;left:0;top:0;bottom:0;width:300px;z-index:30;display:flex;background:{BG};border-right:1px solid {LINE2};box-shadow:12px 0 40px rgba(0,0,0,.6)', drawer))
    return p_page(p_top('Home'), home_body(), overlay)


# ------------------------------------------------------------------ phone: a proposal, and the server list
def phone_proposal():
    top = div('display:flex;flex-direction:column;gap:12px',
              div('display:flex;align-items:center;gap:10px;flex-wrap:wrap', act_badge('Deploy'), span('font-size:22px;font-weight:600;letter-spacing:-.02em', 'shop-api')),
              div(f'color:{MUT};font-size:15px', 'to app-1 · production'),
              div(f'font-size:12px;color:{DIM}', 'proposed by admin-dev at 14:07 UTC · request 7k2f9qxm'),
              div(f'display:flex;align-items:center;gap:14px;padding:12px 14px;border:1px solid {LINE};border-radius:12px;background:{SURF}', ring(83, 46, 3, FG, '50m'),
                  div('', div(f'font-size:12px;color:{DIM}', 'Expires'), div(f'font:500 14px {MONO}', '15:07 UTC')), div('margin-left:auto', pill('1 of 2 signed', 'mute'))))
    changes = card(div('', kv([('Image now', mono('sha256:9f3a…e21 · v57', MUT)), ('Proposed', span('display:inline-flex;align-items:center;gap:8px;flex-wrap:wrap', mono('sha256:1c7d…b90 · v58'), pill('changed', 'white', False)))], 96),
                       div(f'display:flex;align-items:center;gap:8px;padding-top:12px;border-top:1px solid {LINE};font-size:13px;color:{MUT}', icon('check', 14, GREEN, 2.4),
                           'Ports, volumes, secrets, memory limit and health check are unchanged.')),
                   'What changes', None, 'layers', pad='16px')
    terminal = div('display:flex;flex-direction:column;gap:8px', div('font-size:14px;font-weight:600', 'Sign in your terminal'),
                   term([f'<span style="color:{DIM}">$</span> <span style="color:{FG}">sw approve 7k2f9qxm</span>', f'  deploy   <span style="color:{FG}">shop-api</span> to app-1 (production)',
                         '  image    sha256:1c7d…b90', '  policy   v7 · 2 signers',
                         f'  digest   <span style="color:{FG};border-bottom:1px solid {LINE3}">3f9a41…c21e</span>', '',
                         f'  <span style="color:{AMBER}">●</span> <span style="color:{FG}">Touch your security key to sign</span>'], title='terminal'),
                   div(f'font-size:12px;color:{DIM};line-height:1.5', 'Your terminal prints these same fields and this digest. Compare them before you touch your key.'))
    sigs = card(rail([('done', 'Proposed', 'admin-dev from build-1’s image', '14:07'), ('done', 'Signed 1 of 2', 'admin-dev · key …a1c4 · touch confirmed', '14:15'),
                      ('now', 'Your signature', 'hardware key and a touch, in your terminal', 'waiting'), ('todo', 'Server verifies', 'app-1 checks both signatures against policy v7', ''),
                      ('todo', 'Applied and healthy', 'rolled back by the server if a check fails', '')]), 'Signatures', None, 'key', pad='16px')
    return p_page(p_top('', 'Proposals'), [top, changes, terminal, sigs])


def srv_card(name, sub, status, use):
    def g(label, v):
        if v is None:
            return div('flex:1;min-width:0', div(f'font-size:11px;color:{DIM};margin-bottom:6px', label), div(f'font:400 12px {MONO};color:{DIM}', 'no data'))
        return div('flex:1;min-width:0', div(f'display:flex;justify-content:space-between;font-size:11px;color:{DIM};margin-bottom:6px', span('', label), span(f'font-family:{MONO};color:{FG}', f'{v}%')), gauge(v, None, 8))
    return div(f'background:{SURF};border:1px solid {LINE};border-radius:12px;padding:14px 16px;display:flex;flex-direction:column;gap:14px',
               div('display:flex;align-items:center;gap:12px', icon('server', 18, DIM), div('flex:1;min-width:0', div('font-size:15px;font-weight:600', name), div(f'font:400 12px {MONO};color:{DIM}', sub)), status),
               div('display:flex;gap:14px', g('CPU', use[0]), g('Memory', use[1]), g('Disk', use[2])))


def phone_servers():
    body = [h1('Servers', '7 servers. 6 are reporting.', 'Infrastructure'), btn('Add a server', 'pri', 'plus', href='AddServer.dc.html', x='width:100%;height:44px;'),
            searchbox('Search servers', None),
            srv_card('edge-1', '10.0.0.11 · edge', pill('Reporting', 'ok'), (22, 41, 38)), srv_card('web-1', '10.0.0.21 · web', pill('Reporting', 'ok'), (34, 52, 47)),
            srv_card('app-1', '10.0.0.31 · apps', pill('Reporting', 'ok'), (22, 63, 38)), srv_card('edge-2', '10.0.0.22 · edge', pill('Silent 14 min', 'warn'), (None, None, None))]
    return p_page(p_top('Servers'), body)


# ------------------------------------------------------------------ tablet: proposals with the menu as a rail of icons
def tablet_rail(active='proposals'):
    rows = ''
    for _, items in NAV:
        for ic, label, file, count, key in items:
            on = key == active
            st = (f'position:relative;display:flex;align-items:center;justify-content:center;width:44px;height:44px;border-radius:10px;text-decoration:none;'
                  + (f'background:{SURF2};color:{FG};box-shadow:inset 0 0 0 1px {LINE};' if on else f'color:{MUT};'))
            badge = span(f'position:absolute;right:2px;top:2px;min-width:16px;height:16px;padding:0 4px;border-radius:999px;background:{FG};color:#000;font:600 10px {MONO};display:flex;align-items:center;justify-content:center', count) if key == 'proposals' else ''
            rows += el('a', st, [icon(ic, 18, FG if on else DIM), badge], href='%s.dc.html' % file, cls='nv', aria_label=label)
        rows += div(f'width:28px;height:1px;background:{LINE};margin:6px 0')
    return el('aside', f'flex:0 0 68px;box-sizing:border-box;border-right:1px solid {LINE};padding:16px 0 14px;display:flex;flex-direction:column;align-items:center;gap:4px;background:{BG}',
              [div('padding-bottom:14px', logo(24)), rows, div('margin-top:auto', avatar('AO', 34))])


def tablet_proposals():
    head = page_head('Proposals', 'A change waiting for people. It runs only after enough hardware keys have signed it.', [btn('Propose change', 'pri', 'plus')], over='Inbox')
    tb = tabs([('Waiting for you', 2, True, None), ('Waiting for others', 1, False, None), ('Applied', 24, False, None), ('Expired', 3, False, None)])
    lst = div('flex:0 0 270px;min-width:0;display:flex;flex-direction:column;gap:12px',
              plist_item('Deploy', False, 'shop-api', 'to app-1 · production', 'by admin-dev 9 min ago', 1, 2, True, '50 min left'),
              plist_item('Secret', False, 'shop-worker', 'DATABASE_URL on app-2', 'by you 52 min ago', 0, 2, False, '7 min left', True),
              plist_item('Restore', True, 'shop-db', 'staging on db-1', 'by admin-dev 21 min ago', 0, 1, False, '38 min left'))
    top = div('display:flex;flex-wrap:wrap;align-items:center;gap:12px;margin-bottom:18px',
              div('flex:1 1 200px;min-width:0', div('display:flex;align-items:center;gap:10px;flex-wrap:wrap', act_badge('Deploy'), span('font-size:18px;font-weight:600;letter-spacing:-.02em', 'shop-api')),
                  div(f'color:{MUT};font-size:14px;margin-top:2px', 'to app-1 · production'), div(f'margin-top:4px;font-size:12px;color:{DIM}', 'by admin-dev at 14:07 UTC · request 7k2f9qxm')),
              div('display:flex;align-items:center;gap:10px', div(f'text-align:right;font-size:12px;color:{DIM}', 'Expires', div(f'font:500 13px {MONO};color:{FG}', '15:07 UTC')), ring(83, 44, 3, FG, '50m')))
    changes = div(f'border:1px solid {LINE};border-radius:10px;overflow:hidden',
                  table(['Setting', 'Now', 'Proposed'], [['Image', mono('9f3a…e21', MUT), span('display:inline-flex;align-items:center;gap:8px;white-space:nowrap', mono('1c7d…b90'), pill('changed', 'white', False))],
                                                         ['Other settings', span(f'color:{DIM}', 'five'), span(f'color:{DIM}', 'unchanged')]], [26, 34, 40]))
    terminal = term([f'<span style="color:{DIM}">$</span> <span style="color:{FG}">sw approve 7k2f9qxm</span>', f'  deploy   <span style="color:{FG}">shop-api</span> to app-1 (production)',
                     f'  digest   <span style="color:{FG};border-bottom:1px solid {LINE3}">3f9a41…c21e</span>   compare with this page', '',
                     f'  <span style="color:{AMBER}">●</span> <span style="color:{FG}">Touch your security key to sign</span>'], title='terminal')
    sigs = rail([('done', 'Proposed', 'admin-dev', '14:07'), ('done', 'Signed 1 of 2', 'admin-dev · touch confirmed', '14:15'), ('now', 'Your signature', 'in your terminal', 'waiting'),
                 ('todo', 'Server verifies', 'app-1 checks against policy v7', '')], 8)
    detail = card(div('', top, div('display:flex;flex-direction:column;gap:14px', div('font-size:14px;font-weight:600', 'What changes'), changes,
                                   div('font-size:14px;font-weight:600;margin-top:4px', 'Sign in your terminal'), terminal,
                                   div('font-size:14px;font-weight:600;margin-top:4px', 'Signatures'), sigs)), pad='20px', x='flex:1 1 360px')
    content = div('flex:1;min-width:0;padding:24px 24px 32px;box-sizing:border-box;display:flex;flex-direction:column;gap:18px', head, tb, div('display:flex;flex-wrap:wrap;gap:16px;align-items:flex-start', lst, detail))
    main = div('flex:1;min-width:0;display:flex;flex-direction:column;min-height:100vh', crumbs([crumb('example-org'), crumb('Proposals', False)]), content, statusbar())
    return div(f'display:flex;min-height:100vh;width:100%;background:{BG};color:{FG};font-family:{SANS};font-size:14px;line-height:1.5;-webkit-font-smoothing:antialiased', tablet_rail(), main)


PAGES = [
    ('PhoneSignIn', 'Phone: sign in', phone_sign_in, 900, 390),
    ('PhoneHome', 'Phone: home', phone_home, 1100, 390),
    ('PhoneMenu', 'Phone: the menu', phone_menu, 1100, 390),
    ('PhoneProposal', 'Phone: a proposal', phone_proposal, 1300, 390),
    ('PhoneServers', 'Phone: servers', phone_servers, 1300, 390),
    ('TabletProposals', 'Tablet: proposals', tablet_proposals, 1300, 820),
]
