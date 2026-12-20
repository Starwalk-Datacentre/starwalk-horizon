"""Home and Proposals."""
from kit import *
from parts import *


def dotgrid(h=280):
    return div(f'position:absolute;left:0;right:0;top:0;height:{h}px;z-index:0;pointer-events:none;background-image:radial-gradient(#2a2a2a 1px,transparent 1px);'
               f'background-size:22px 22px;-webkit-mask-image:linear-gradient(to bottom,#000,transparent);mask-image:linear-gradient(to bottom,#000,transparent)', aria_hidden='true')


def prop_row(badge, data, name, where, meta, summary, signers, need, command, hint, rpct, rlabel, urgent=False):
    left = div('flex:1 1 320px;min-width:0',
               div('display:flex;align-items:center;gap:10px;flex-wrap:wrap', act_badge(badge, data),
                   span('font-size:15px;font-weight:600;letter-spacing:-.01em', name), span(f'color:{MUT};font-size:14px', where)),
               div(f'margin-top:4px;font-size:12px;color:{DIM}', meta),
               div(f'margin-top:8px;font-size:13px;color:{MUT};max-width:64ch', summary) if summary else '',
               div('display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:10px', signers, span(f'font-size:12px;color:{DIM}', need)),
               div('margin-top:10px', cmd(command, hint)))
    right = div('display:flex;flex-direction:column;align-items:flex-end;justify-content:space-between;gap:14px',
                ring(rpct, 46, 3, RED if urgent else FG, rlabel), btn('Review', 'sec', rt='arrow', href='Proposals.dc.html'))
    return div(f'display:flex;flex-wrap:wrap;gap:16px;padding:14px 20px;border-top:1px solid {LINE}', left, right)


def fleet_strip():
    nodes = [('edge-1', '10.0.0.21', 'ok', 41), ('web-1', '10.0.0.11', 'ok', 52), ('web-2', '10.0.0.12', 'deploy', 49), ('app-1', '10.0.0.31', 'ok', 63),
             ('app-2', '10.0.0.32', 'warn', 88), ('db-1', '10.0.0.41', 'ok', 71), ('edge-2', '10.0.0.22', 'off', 0)]
    cols = ''
    for name, ip, st, mem in nodes:
        if st == 'off':
            dot = span(f'width:14px;height:14px;border-radius:50%;border:1px dashed {DIM};background:{BG};box-sizing:border-box')
            g = div(f'height:6px;width:100%;border:1px dashed {LINE2};border-radius:2px;box-sizing:border-box')
        else:
            ring_c = AMBER if st == 'warn' else 'rgba(255,255,255,.12)'
            dot = span(f'width:14px;height:14px;border-radius:50%;background:{FG};box-shadow:0 0 0 4px {ring_c};box-sizing:border-box')
            g = gauge(mem, h=6)
        sub = 'silent' if st == 'off' else 'deploying' if st == 'deploy' else ip
        cols += div('flex:1 1 0;min-width:64px;display:flex;flex-direction:column;align-items:center;gap:8px;text-align:center;position:relative;z-index:1',
                    div(f'height:20px;display:flex;align-items:center;background:{SURF};padding:0 8px', dot),
                    div('line-height:1.3', div('font-size:13px;font-weight:500;color:' + (FG if st != 'off' else MUT), name), div(f'font:400 11px {MONO};color:{DIM}', sub)),
                    div('width:80%', g))
    star = div('display:flex;flex-direction:column;align-items:center;gap:8px;flex:0 0 72px;position:relative;z-index:1',
               div(f'height:20px;display:flex;align-items:center;background:{SURF};padding:0 8px', f'<svg viewBox="-18 -18 36 36" width="22" height="22" aria-hidden="true"><path d="{star_path(0, 0, 16)}" fill="{FG}"/></svg>'),
               div('line-height:1.3;text-align:center', div('font-size:13px;font-weight:500', 'Platform'), div(f'font:400 11px {MONO};color:{DIM}', 'no authority')))
    line = div(f'position:absolute;left:40px;right:40px;top:10px;height:0;border-top:1px dashed {LINE3};z-index:0')
    return div('position:relative;display:flex;gap:4px;align-items:flex-start', line, star, cols)


def home():
    head = page_head('Good afternoon, admin-ops',
                     'Two proposals need your signature. One deploy is in flight. edge-2 has been silent for 14 minutes.',
                     [btn('Propose change', 'sec', 'edit', href='Proposals.dc.html'), btn('New resource', 'pri', 'plus', href='NewResource.dc.html')],
                     over='Friday 18 December · 14:16 UTC')
    k = div('display:flex;flex-wrap:wrap;gap:16px',
            kpi('Waiting for you', '2', 'of 3 proposals', 'inbox', div('display:flex;gap:6px', ring(83, 28, 3, FG), ring(12, 28, 3, RED), ring(63, 28, 3, FG)),
                'Next expires in 7 min', delta('1 urgent', 'warn')),
            kpi('Apps', '12', 'apps', 'cube', segbar([(10, 'ok'), (1, 'run'), (1, 'bad')]),
                '10 running · 1 deploying', delta('1 degraded', 'bad')),
            kpi('Servers reporting', '6', 'of 7', 'server', dots(['ok'] * 6 + ['off']), 'edge-2 silent 14 min', delta('policy v7', 'ok')),
            kpi('Certificates', '1', 'expired', 'shield', tickstrip(16, marks=(3, 7, 12), red=(0,)), '3 more in 30 days', delta('verified', 'ok'), vcolor=RED))

    rows = prop_row('Deploy', False, 'shop-api', 'to app-1 · production',
                    'proposed by admin-dev 9 min ago · expires 15:07 UTC · image 1c7d…b90 replaces 9f3a…e21', '',
                    signer('admin-dev', 'done') + signer('you', 'you'), '2 different signers in production',
                    'sw approve 7k2f9qxm', 'digest 3f9a41…c21e', 83, '50m')
    rows += prop_row('Secret', False, 'shop-worker', 'DATABASE_URL on app-2 · production',
                     'proposed by you 52 min ago · expires in 7 min · sealed to the key of app-2, unreadable here', '',
                     signer('you', 'you') + signer('a second signer', 'todo'), '2 different signers in production',
                     'sw approve m4tq8z1c', 'digest a07c5d…91f3', 12, '7m', urgent=True)
    queue = card_flush(rows + div(f'padding:12px 20px;border-top:1px solid {LINE};font-size:12px;color:{DIM};display:flex;align-items:center;gap:8px', icon('lock', 13),
                                  'A third proposal, a staging restore, is waiting on admin-dev or admin-lead. Your key is not in scope for it.'),
                       'Waiting for your signature', 'Signing happens in your terminal. This page cannot approve anything.', 'inbox',
                       right=btn('All proposals', 'ghost', rt='arrow', href='Proposals.dc.html'), x='flex:1')
    fleet = card(fleet_strip(), 'Fleet', '6 of 7 reporting · policy v7 on all', 'server',
                 right=btn('Open the map', 'ghost', rt='arrow', href='Servers.dc.html'))
    leftcol = div('flex:3 1 560px;min-width:0;display:flex;flex-direction:column;gap:16px', queue, fleet)

    flight = card(div('',
                      rail([('done', 'Signed 2 of 2', 'admin-lead 14:10 · admin-dev 14:11', '14:11'),
                            ('done', 'Verified on web-2', 'policy v7 · registry allowed', '14:14'),
                            ('done', 'Pulled and started', 'sha256:5d1e…a47 · rootless', '14:14'),
                            ('now', 'Health check', '3 of 5 passed · next in 12 s', 'now'),
                            ('todo', 'Switch traffic', 'then v142 is stopped', '')], 4),
                      div(f'margin-top:14px;padding-top:12px;border-top:1px solid {LINE};font-size:12px;color:{DIM}', 'A failed check puts v142 back by itself. This page only watches.')),
                  'In flight', 'shop-web v143 to web-2', 'play', right=pill('Deploying', 'ok'))
    attn = card(div('margin-top:-6px',
                    attn_item('shield', 'bad', 'web.example.com certificate expired', 'ended 16 Dec · renewal fails: connection refused', 'CA.dc.html'),
                    attn_item('server', 'warn', 'edge-2 is silent', 'no report for 14 min · 2 apps, 4 certificates on it', 'Servers.dc.html'),
                    attn_item('cube', 'bad', 'grafana hit its memory limit', '3 times in an hour · 256 MB limit set by node policy', 'App.dc.html')),
                'Needs attention', '3 items', 'warn')
    rightcol = div('flex:2 1 380px;min-width:0;display:flex;flex-direction:column;gap:16px', flight, attn)
    row3 = div('display:flex;flex-wrap:wrap;gap:16px;align-items:stretch', leftcol, rightcol)

    return shell('home', [crumb('example-org'), crumb('Home', False)], [head, k, row3], deco=dotgrid())


def plist_item(badge, data, name, where, meta, done, total, selected, expiry, urgent=False):
    segs = ''.join(span(f'flex:1;height:4px;border-radius:2px;background:{FG if i < done else LINE2}') for i in range(total))
    st = (f'display:block;text-decoration:none;padding:16px;border-radius:12px;background:{SURF};border:1px solid {FG if selected else LINE};'
          + (f'box-shadow:0 0 0 1px {FG};' if selected else ''))
    return el('a', st, [
        div('display:flex;align-items:center;justify-content:space-between;gap:8px', act_badge(badge, data), span(f'font-size:12px;color:{RED if urgent else DIM}', expiry)),
        div('margin-top:12px;font-size:14px;font-weight:600;letter-spacing:-.01em', name),
        div(f'font-size:13px;color:{MUT}', where),
        div(f'margin-top:4px;font-size:12px;color:{DIM}', meta),
        div('display:flex;gap:4px;margin-top:14px', segs),
        div(f'margin-top:6px;font-size:12px;color:{DIM}', f'{done} of {total} signed')], href='Proposals.dc.html', cls='nv')


def proposals():
    head = page_head('Proposals',
                     'A proposal is a change waiting for people. It runs only after enough hardware keys have signed it and the server has checked its own policy.',
                     [btn('Filter', 'sec', 'filter'), btn('Propose change', 'pri', 'plus', href='NewResource.dc.html')], over='Inbox')
    tb = tabs([('Waiting for you', 2, True, None), ('Waiting for others', 1, False, None), ('Applied', 24, False, None), ('Expired', 3, False, None)])
    lst = div('flex:1 1 320px;max-width:400px;min-width:0;display:flex;flex-direction:column;gap:12px',
              plist_item('Deploy', False, 'shop-api', 'to app-1 · production', 'proposed by admin-dev 9 min ago', 1, 2, True, '50 min left'),
              plist_item('Secret', False, 'shop-worker', 'DATABASE_URL on app-2 · production', 'proposed by you 52 min ago', 0, 2, False, '7 min left', True),
              plist_item('Restore', True, 'shop-db', 'staging on db-1 · from 17 Dec 02:00', 'proposed by admin-dev 21 min ago', 0, 1, False, '38 min left'))

    changes = table(['Setting', 'Now', 'Proposed'], [
        ['Image', mono('sha256:9f3a…e21 · v57', MUT), span('display:inline-flex;align-items:center;gap:8px', mono('sha256:1c7d…b90 · v58'), pill('changed', 'white', False))],
        ['Ports', mono('8080', MUT), span(f'color:{DIM}', 'unchanged')],
        ['Volumes', mono('/srv/shop/api', MUT), span(f'color:{DIM}', 'unchanged')],
        ['Secrets', mono('3 sealed to app-1', MUT), span(f'color:{DIM}', 'unchanged')],
        ['Memory limit', mono('512 MB', MUT), span(f'color:{DIM}', 'unchanged')],
        ['Health check', mono('GET /healthz 200', MUT), span(f'color:{DIM}', 'unchanged')],
    ], [24, 38, 38])
    changes_box = div(f'border:1px solid {LINE};border-radius:10px;overflow:hidden', changes)

    sigs = rail([('done', 'Proposed', 'admin-dev from build-1’s image', '14:07'),
                 ('done', 'Signed 1 of 2', 'admin-dev · key …a1c4 · touch confirmed', '14:15'),
                 ('now', 'Your signature', 'hardware key and a touch, in your terminal', 'waiting'),
                 ('todo', 'Server verifies', 'app-1 checks both signatures against policy v7', ''),
                 ('todo', 'Applied and healthy', 'rolled back by the server if a check fails', '')])
    policy = kv([('Policy', 'v7, reported 9 s ago'), ('Signers', '2 different people'), ('Registry', 'registry.example.com'), ('Runs as', 'rootless, user app-shop'), ('Expires', '15:07 UTC')], 92)

    terminal = term([
        f'<span style="color:{DIM}">$</span> <span style="color:{FG}">sw approve 7k2f9qxm</span>',
        f'  deploy   <span style="color:{FG}">shop-api</span> to app-1 (production)',
        '  image    sha256:1c7d…b90   replaces sha256:9f3a…e21',
        '  policy   v7 · 2 signers · registry.example.com allowed',
        f'  digest   <span style="color:{FG};border-bottom:1px solid {LINE3}">3f9a41…c21e</span>   compare with this page',
        '',
        f'  <span style="color:{AMBER}">●</span> <span style="color:{FG}">Touch your security key to sign</span>'], title='terminal')

    cols = div('display:flex;flex-wrap:wrap;gap:24px',
               div('flex:3 1 380px;min-width:0;display:flex;flex-direction:column;gap:12px',
                   div('font-size:14px;font-weight:600', 'What changes'), changes_box,
                   div('margin-top:8px;font-size:14px;font-weight:600', 'Sign in your terminal'), terminal,
                   div(f'font-size:12px;color:{DIM}', 'Your terminal prints these same fields and this digest. Compare them before you touch your key.')),
               div('flex:2 1 260px;min-width:0;display:flex;flex-direction:column;gap:12px',
                   div('font-size:14px;font-weight:600', 'Signatures'), sigs,
                   div('margin-top:8px;font-size:14px;font-weight:600', 'Policy on app-1'), policy))
    top = div('display:flex;flex-wrap:wrap;align-items:center;gap:16px;margin-bottom:22px',
              div('flex:1 1 300px;min-width:0',
                  div('display:flex;align-items:center;gap:10px;flex-wrap:wrap', act_badge('Deploy'), span('font-size:20px;font-weight:600;letter-spacing:-.02em', 'shop-api'),
                      span(f'color:{MUT};font-size:16px', 'to app-1 · production')),
                  div(f'margin-top:4px;font-size:13px;color:{DIM}', 'proposed by admin-dev at 14:07 UTC · request 7k2f9qxm')),
              div('display:flex;align-items:center;gap:12px', div(f'text-align:right;font-size:12px;color:{DIM}', 'Expires', div(f'font:500 13px {MONO};color:{FG}', '15:07 UTC')), ring(83, 46, 3, FG, '50m')))
    detail_all = card(div('', top, cols), pad='24px', x='flex:999 1 560px')
    body = [head, tb, div('display:flex;flex-wrap:wrap;gap:20px;align-items:flex-start', lst, detail_all)]
    return shell('proposals', [crumb('example-org'), crumb('Proposals', False)], body)
