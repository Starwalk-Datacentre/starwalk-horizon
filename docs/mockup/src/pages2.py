"""Projects to resource: Projects, New resource, App overview, App deployments, App environment."""
from kit import *
from parts import *


def sig_avatars(names):
    return avatars(names, 22)


# ------------------------------------------------------------------ Projects
def project_card(name, desc, envs, count, states):
    dots_ = ''.join(span(f'width:8px;height:8px;border-radius:50%;'
                         + (f'background:{FG}' if s == 'ok' else f'background:{RED}' if s == 'bad' else f'border:1px solid {FG};box-sizing:border-box')) for s in states)
    top = div('display:flex;gap:14px;align-items:flex-start', pixel_tile(name, 44),
              div('min-width:0;flex:1', div('font-size:15px;font-weight:600;letter-spacing:-.01em', name), div(f'font-size:13px;color:{MUT};margin-top:2px', desc)),
              span(f'color:{DIM}', icon('more', 16)))
    mid = div('display:flex;gap:6px;flex-wrap:wrap;margin:16px 0', *[chip(e) for e in envs])
    ft = div(f'display:flex;align-items:center;justify-content:space-between;gap:10px;padding-top:14px;border-top:1px solid {LINE};font-size:12px;color:{DIM}',
             span('display:inline-flex;align-items:center;gap:10px', div('display:flex;gap:4px', dots_), f'{len(envs)} environment{"s" if len(envs) > 1 else ""} · {count} resources'),
             div('display:flex;gap:6px', ibtn('plus', 'Add resource', 'width:28px;height:28px;border-radius:6px'), ibtn('sliders', 'Project settings', 'width:28px;height:28px;border-radius:6px')))
    return el('a', f'flex:1 1 300px;max-width:420px;min-width:0;display:block;text-decoration:none;background:{SURF};border:1px solid {LINE};border-radius:12px;padding:18px 20px;box-sizing:border-box',
              [top, mid, ft], href='NewResource.dc.html', cls='nv')


def projects():
    head = page_head('Projects', 'Projects group the apps and databases that belong together. Each has environments, and each environment has its own signing rules.',
                     [searchbox('Search projects', 220), btn('New project', 'pri', 'plus')], over='Workspace')
    who = lambda a: avatars(a, 22)
    rows = [
        [div('', div('font-weight:500', 'shop-web'), div(f'font:400 11px {MONO};color:{DIM}', 'v142 to v143')), 'shop / production', mono('web-2', MUT), pill('Deploying', 'info'), who(['AL', 'AD']), span(f'color:{MUT}', '2 min ago')],
        [div('', div('font-weight:500', 'shop-api'), div(f'font:400 11px {MONO};color:{DIM}', 'v57')), 'shop / production', mono('app-1', MUT), pill('Healthy', 'ok'), who(['AL', 'AD']), span(f'color:{MUT}', '21 h ago')],
        [div('', div('font-weight:500', 'shop-web'), div(f'font:400 11px {MONO};color:{DIM}', 'v144')), 'shop / staging', mono('app-2', MUT), pill('Healthy', 'ok'), span(f'display:inline-flex;align-items:center;gap:8px;color:{MUT};font-size:12px', icon('cube', 14), 'build-1, by policy'), span(f'color:{MUT}', '2 h ago')],
        [div('', div('font-weight:500', 'docs'), div(f'font:400 11px {MONO};color:{DIM}', 'v10')), 'docs / production', mono('edge-1', MUT), pill('Rolled back', 'warn'), who(['AO', 'AD']), span(f'color:{MUT}', '5 h ago')],
        [div('', div('font-weight:500', 'shop-worker'), div(f'font:400 11px {MONO};color:{DIM}', 'v31')), 'shop / production', mono('app-2', MUT), pill('Healthy', 'ok'), who(['AL', 'AO']), span(f'color:{MUT}', '6 d ago')],
    ]
    deploys = card_flush(table(['Application', 'Environment', 'Server', 'Status', 'Signed by', 'Started'], rows, [22, 20, 12, 16, 16, 14]),
                         'Recent deployments', 'Every one carries the signatures it needed', 'upload', right=btn('All deployments', 'ghost', rt='arrow', href='AppDeployments.dc.html'))
    grid = div('display:flex;flex-wrap:wrap;gap:16px',
               project_card('shop', 'The storefront: web, api, worker and their databases.', ['production', 'staging'], 6, ['ok', 'ok', 'ok', 'ok', 'run', 'ok']),
               project_card('docs', 'Public documentation site.', ['production'], 1, ['ok']),
               project_card('internal', 'Grafana and the metrics database.', ['production'], 3, ['bad', 'ok', 'ok']),
               el('a', f'flex:1 1 300px;max-width:420px;min-height:156px;display:flex;align-items:center;justify-content:center;gap:10px;border:1px dashed {LINE3};border-radius:12px;color:{MUT};font-size:14px;text-decoration:none;box-sizing:border-box',
                  [icon('plus', 16), 'New project'], href='NewResource.dc.html', cls='nv'))
    body = [head, deploys,
            div('display:flex;align-items:baseline;justify-content:space-between', div('', div('font-size:18px;font-weight:600;letter-spacing:-.02em', 'Your projects'), div(f'font-size:13px;color:{DIM}', 'Workspaces for apps, databases and the people who sign for them')),
                btn('View all', 'ghost', rt='arrow')),
            grid]
    return shell('projects', [crumb('example-org'), crumb('Projects', False)], body)


# ------------------------------------------------------------------ New resource
def res_tile(ic, title, tag, desc, notes, lettered=None, primary='Propose', href='Proposals.dc.html'):
    glyph = (div(f'width:40px;height:40px;border-radius:10px;background:{SURF2};border:1px solid {LINE2};display:flex;align-items:center;justify-content:center;font:500 14px {MONO};color:{FG};flex:none', lettered)
             if lettered else div(f'width:40px;height:40px;border-radius:10px;background:{SURF2};border:1px solid {LINE2};display:flex;align-items:center;justify-content:center;color:{FG};flex:none', icon(ic, 20)))
    head = div('display:flex;gap:12px;align-items:center', glyph, div('min-width:0', div('font-size:14px;font-weight:600;letter-spacing:-.01em', title), div(f'font-size:12px;color:{DIM}', tag)))
    body = div(f'margin-top:12px;font-size:13px;color:{MUT};min-height:60px', desc)
    chips_ = div('display:flex;gap:6px;flex-wrap:wrap;margin-top:12px', *[chip(n, 'height:20px;font-size:11px') for n in notes]) if notes else ''
    ft = div('display:flex;align-items:center;justify-content:space-between;margin-top:16px;padding-top:14px;border-top:1px solid ' + LINE, btn('Docs', 'sec', x='height:30px;padding:0 12px'), btn(primary, 'pri', rt='arrow', href=href, x='height:30px;padding:0 12px'))
    return div(f'flex:1 1 300px;min-width:0;background:{SURF};border:1px solid {LINE};border-radius:12px;padding:18px 18px 16px;box-sizing:border-box;display:flex;flex-direction:column', head, body, chips_, div('margin-top:auto', ft))


def new_resource():
    head = page_head('New resource', 'Pick what to run in shop, production. Nothing starts until the proposal is signed.', [btn('Reload', 'sec', 'refresh')], over='shop · production')
    note = callout('lock', 'Production here needs 2 signers (policy v7)',
                   'Servers pull images by digest from registry.example.com and run them without root. Git sources build on build-1, never on the machine that runs them.')
    tools = div('display:flex;flex-wrap:wrap;gap:10px', div('flex:1 1 320px;min-width:0', searchbox('Search resources', None)), btn('Filter', 'sec', 'filter'), btn('All categories', 'sec', rt='updown'))
    apps = card(div('display:flex;flex-wrap:wrap;gap:16px',
                    res_tile('branch', 'Git repository', 'Git source · public', 'Build any public repository on build-1, then propose the image by digest.', ['builds on build-1']),
                    res_tile('key', 'Git repository, deploy key', 'Git source · private', 'A read-only deploy key held by build-1. Horizon never sees it.', ['key stays on build-1']),
                    res_tile('branch', 'Git repository, GitHub App', 'Git source', 'Pull request previews go to staging under a build identity the node policy trusts.', ['staging only']),
                    res_tile('term', 'Dockerfile', 'Docker source', 'Build a Dockerfile on build-1 and publish a signed image.', ['builds on build-1']),
                    res_tile('layers', 'Docker Compose', 'Docker source · checked subset', 'A compose file, translated to rootless units. Privileged mode, host mounts and sockets are refused.', ['no privileged', 'no host mounts']),
                    res_tile('cube', 'Docker image', 'Docker source', 'Run a prebuilt image from an allowed registry.', ['by digest only'], href='ProposeDeploy.dc.html')),
                'Applications', '6 sources', 'cube')
    dbs = card(div('display:flex;flex-wrap:wrap;gap:12px',
                   *[div(f'flex:1 1 160px;min-width:0;background:{SURF2};border:1px solid {LINE};border-radius:10px;padding:14px;display:flex;flex-direction:column;gap:10px',
                         div('display:flex;align-items:center;gap:10px', div(f'width:30px;height:30px;border-radius:8px;border:1px solid {LINE2};background:{SURF};display:flex;align-items:center;justify-content:center;font:500 12px {MONO}', l), div('font-size:13px;font-weight:600', n)),
                         div(f'font-size:12px;color:{DIM};min-height:34px', d), btn('Propose', 'sec', rt='arrow', href='Proposals.dc.html', x='height:28px;padding:0 10px;align-self:flex-start'))
                     for l, n, d in [('Pg', 'PostgreSQL', 'Relational, strong SQL support.'), ('My', 'MySQL', 'Relational, web and general purpose.'), ('Ma', 'MariaDB', 'Drop-in replacement for MySQL.'),
                                     ('Re', 'Redis', 'In-memory store, cache and broker.'), ('Mo', 'MongoDB', 'Document store for JSON-like data.'), ('Ch', 'ClickHouse', 'Column store for analytics.')]]),
               'Databases', 'TLS from your own CA · backups encrypted on the server to an offline key', 'db')
    return shell('projects', [crumb('example-org'), crumb('shop'), crumb('production'), crumb('New resource', False)], [head, note, tools, apps, dbs])


# ------------------------------------------------------------------ App (resource) pages
def app_menu(active):
    g = [('Resource', [('cube', 'Overview', 'App', 'overview'), ('upload', 'Deployments', 'AppDeployments', 'deploys'), ('log', 'Runtime logs', None, 'logs'), ('pulse', 'Metrics', 'Monitor', 'metrics')]),
         ('Settings', [('sliders', 'General', None, 'general'), ('globe', 'Domains', None, 'domains'), ('lock', 'Environment and secrets', 'AppEnv', 'env'), ('disk', 'Storage', None, 'storage'), ('pulse', 'Health check', None, 'health')]),
         ('Automation', [('clock', 'Scheduled tasks', None, 'tasks'), ('link', 'Webhooks', None, 'hooks'), ('db', 'Backups', None, 'backups')]),
         ('Operations', [('shield', 'Policy', 'Policy', 'policy'), ('refresh', 'Resource operations', None, 'ops'), ('trash', 'Danger zone', 'ProposeRemove', 'danger')])]
    return submenu([(lab, [(i, t, f, k == active) for i, t, f, k in items]) for lab, items in g])


def app_crumbs():
    return [crumb('example-org'), crumb('shop'), crumb('production'), crumb('shop-api'), pill('Running', 'ok', True, 'height:26px')]


def app_right():
    return btn('Links', 'sec', rt='chev') + btn('Propose', 'pri', rt='chev')


def release_rail(items):
    nodes = ''
    for label, sub, st in items:
        if st == 'cur':
            c = span(f'width:18px;height:18px;border-radius:50%;background:{FG};box-shadow:0 0 0 5px rgba(255,255,255,.12);display:block')
        elif st == 'done':
            c = span(f'width:12px;height:12px;border-radius:50%;background:{LINE3};display:block')
        else:
            c = span(f'width:14px;height:14px;border-radius:50%;border:1px dashed {FG};box-sizing:border-box;display:block;background:{SURF}')
        nodes += div('flex:1 1 0;min-width:0;display:flex;flex-direction:column;align-items:center;gap:10px;text-align:center;position:relative;z-index:1',
                     div(f'height:22px;display:flex;align-items:center;background:{SURF};padding:0 10px', c),
                     div('line-height:1.3', div(f'font:500 13px {MONO};color:{FG if st != "done" else MUT}', label), div(f'font-size:12px;color:{DIM}', sub)))
    line = div(f'position:absolute;left:6%;right:6%;top:11px;height:0;border-top:1px solid {LINE3};z-index:0')
    return div('position:relative;display:flex;gap:4px', line, nodes)


def app_overview():
    hdr = div(f'display:flex;flex-wrap:wrap;align-items:center;gap:16px;background:{SURF};border:1px solid {LINE};border-radius:12px;padding:20px',
              pixel_tile('shop-api', 52),
              div('flex:1 1 320px;min-width:0',
                  div('display:flex;align-items:center;gap:10px;flex-wrap:wrap', el('h1', 'margin:0;font-size:22px;font-weight:600;letter-spacing:-.025em', 'shop-api'), pill('Running (healthy)', 'ok')),
                  div('display:flex;gap:6px;flex-wrap:wrap;margin-top:10px', chip('production'), chip('app-1'), chip('v57'), chip('shop/api@sha256:9f3a…e21'),
                      el('a', f'display:inline-flex;align-items:center;gap:6px;height:22px;font-size:12px;color:{MUT}', [icon('ext', 13), 'api.example.com'], href='#', cls='lk'))),
              div('display:flex;gap:8px;flex-wrap:wrap', btn('Restart', 'sec', 'refresh'), btn('Propose deploy', 'pri', 'upload', href='ProposeDeploy.dc.html')))
    use = card(div('display:flex;flex-direction:column;gap:18px',
                   *[div('', div('display:flex;justify-content:space-between;align-items:baseline;margin-bottom:8px', span(f'display:inline-flex;align-items:center;gap:8px;font-size:13px;color:{MUT}', icon(i, 15), l), span(f'font:500 13px {MONO}', v)), gauge(p))
                     for i, l, v, p in [('cpu', 'CPU', '22%', 22), ('ram', 'Memory', '322 of 512 MB', 63), ('net', 'Network', '4.2 Mbps', 18)]],
                   div(f'font-size:12px;color:{DIM}', 'Limits come from the policy on app-1. Only root on app-1 can change them.')),
               'Resources', 'Last hour, reported by the agent 9 s ago', 'cpu', flex='1 1 300px')
    bars = ''.join(span(f'flex:1;height:26px;border-radius:2px;background:{AMBER if i == 31 else GREEN if i < 47 else LINE2}') for i in range(48))
    health = card(div('',
                      div('display:flex;gap:4px', bars),
                      div(f'display:flex;justify-content:space-between;margin-top:8px;font-size:12px;color:{DIM}', span('', 'Last 48 checks'), span('', 'now')),
                      div(f'margin-top:16px;display:flex;flex-direction:column;gap:0'),
                      kv([('Check', 'GET /healthz, expect 200'), ('Interval', 'every 5 s, 10 retries'), ('Last result', '200 OK in 12 ms'), ('Rolls back if', '5 checks fail after a deploy')], 104)),
                  'Health check', 'Run by the agent, not by Horizon', 'pulse', right=pill('47 of 48 ok', 'ok'), flex='1 1 300px')
    row1 = div('display:flex;flex-wrap:wrap;gap:16px', use, health)
    rel = card(release_rail([('v52', '9 d ago', 'done'), ('v53', '9 d ago', 'done'), ('v54', 'rolled back', 'done'), ('v55', '9 d ago', 'done'), ('v56', '4 d ago', 'done'), ('v57', 'now · 21 h ago', 'cur'), ('v58', 'proposed', 'prop')]),
               'Releases', 'The last six and the one waiting for signatures', 'layers', right=btn('All deployments', 'ghost', rt='arrow', href='AppDeployments.dc.html'), flex='3 1 440px')
    pol = card(div('', kv([('Policy', 'v7 on app-1'), ('Production', '2 different signers'), ('Registry', 'registry.example.com'), ('Runs as', 'rootless, user app-shop'), ('Limits', '512 MB · 2 cpu · no host paths')], 100),
                   div('display:flex;align-items:center;gap:10px;margin-top:14px;font-size:12px;color:' + DIM, avatars(['AL', 'AD', 'AO'], 24), 'may sign for this resource')),
               'Policy for this resource', 'Set by the owner of app-1', 'shield', flex='2 1 300px')
    row2 = div('display:flex;flex-wrap:wrap;gap:16px', rel, pol)
    cont = card_flush(table(['Container', 'Image', 'State', 'Restarts', 'Action'], [
        [div('', div('font-weight:500', 'shop-api'), div(f'font:400 11px {MONO};color:{DIM}', 'web service')), mono('shop/api@sha256:9f3a…e21', MUT), pill('Running (healthy)', 'ok'), mono('0', MUT), btn('Restart', 'sec', x='height:28px;padding:0 10px')],
        [div('', div('font-weight:500', 'shop-api-migrate'), div(f'font:400 11px {MONO};color:{DIM}', 'job, runs on deploy')), mono('shop/api@sha256:9f3a…e21', MUT), pill('Exited (0)', 'mute'), mono('0', MUT), btn('Run again', 'sec', x='height:28px;padding:0 10px')],
    ], [24, 34, 18, 10, 14]), 'Containers', 'Rootless, one user per app', 'cube')
    return shell('projects', app_crumbs(), [hdr, row1, row2, cont], menu=app_menu('overview'), right=app_right())


def app_deployments():
    head = page_head('Deployments', 'Every release of shop-api with the people who signed it and what the server checked.', [seg([('All', True), ('Healthy', False), ('Rolled back', False)])], over='shop-api')
    who = lambda a: avatars(a, 22)
    rows = [
        [mono('v58', FG), mono('1c7d…b90', MUT), 'fix: retry on 503 from billing', span(f'display:inline-flex;align-items:center;gap:8px', who(['AD']), span(f'font-size:12px;color:{DIM}', '1 of 2')), pill('Proposed', 'info'), mono('·', DIM), span(f'color:{MUT}', '9 min ago')],
        [div('display:flex;align-items:center;gap:8px', mono('v57', FG), pill('current', 'white', False)), mono('9f3a…e21', MUT), 'perf: cache price lookups', who(['AL', 'AD']), pill('Healthy', 'ok'), mono('48 s', MUT), span(f'color:{MUT}', '21 h ago')],
        [mono('v56', FG), mono('6be2…41a', MUT), 'chore: bump the base image', who(['AL', 'AO']), pill('Healthy', 'ok'), mono('51 s', MUT), span(f'color:{MUT}', '4 d ago')],
        [mono('v55', FG), mono('21c9…d07', MUT), 'fix: null address at checkout', who(['AL', 'AD']), pill('Healthy', 'ok'), mono('44 s', MUT), span(f'color:{MUT}', '9 d ago')],
        [mono('v54', FG), mono('0aa7…c3e', MUT), 'feat: order webhooks', who(['AL', 'AO']), pill('Rolled back', 'warn'), mono('2 m 10 s', MUT), span(f'color:{MUT}', '12 d ago')],
        [mono('v53', FG), mono('b4d1…92f', MUT), 'fix: rounding on discounts', who(['AL', 'AD']), pill('Healthy', 'ok'), mono('47 s', MUT), span(f'color:{MUT}', '15 d ago')],
        [mono('v52', FG), mono('77ea…1d5', MUT), 'feat: gift cards', who(['AL', 'AO']), pill('Healthy', 'ok'), mono('52 s', MUT), span(f'color:{MUT}', '19 d ago')],
    ]
    tbl = card_flush(table(['Version', 'Image', 'Change', 'Signed by', 'Result', 'Time', 'When'], rows, [10, 12, 30, 14, 13, 10, 11]),
                     'Release history', 'Newest first', 'upload', right=btn('Filter', 'sec', 'filter'))
    chain = card(div('display:flex;flex-wrap:wrap;gap:12px',
                     *[div(f'flex:1 1 180px;min-width:0;border:1px solid {LINE2};border-radius:10px;padding:14px;background:{SURF2}',
                           div('display:flex;align-items:center;gap:8px;font-size:13px;font-weight:500', icon('check', 14, GREEN, 2.4), t), div(f'margin-top:6px;font-size:12px;color:{DIM}', s))
                       for t, s in [('Signed by admin-lead', 'key …58d0 · touch confirmed · 14 Dec 10:12'), ('Signed by admin-dev', 'key …a1c4 · touch confirmed · 14 Dec 10:14'),
                                    ('Verified on app-1', 'policy v6 · scope, registry and digest checked'), ('Pulled by digest', 'sha256:9f3a…e21 from registry.example.com'),
                                    ('Healthy after 48 s', '5 of 5 checks · traffic switched')]]),
                 'Receipts for v57', 'What each party recorded, in order', 'shield')
    return shell('projects', app_crumbs(), [head, tbl, chain], menu=app_menu('deploys'), right=app_right())


def app_env():
    head = page_head('Environment and secrets', 'Values you set here are encrypted in your terminal to the key of app-1. Horizon only ever holds ciphertext.',
                     [btn('Propose a change', 'pri', 'plus')], over='shop-api')
    how = card(div('display:flex;flex-direction:column;gap:14px',
                   *[div('display:flex;gap:12px', div(f'width:22px;height:22px;border-radius:50%;border:1px solid {LINE3};display:flex;align-items:center;justify-content:center;font:500 11px {MONO};color:{MUT};flex:none', str(i)),
                         div('', div('font-size:13px;font-weight:500', t), div(f'font-size:12px;color:{DIM}', s)))
                     for i, (t, s) in enumerate([('Encrypt on your machine', 'Your terminal seals the value to the public key of app-1.'),
                                                 ('Store the ciphertext', 'Horizon keeps what it cannot open.'),
                                                 ('Open on the server', 'app-1 decrypts at deploy time and hands it over as a credential, never on a command line.')], 1)]),
               'How a secret travels', None, 'lock', flex='1 1 300px')
    ter = card(div('display:flex;flex-direction:column;gap:12px',
                   term([f'<span style="color:{DIM}">$</span> <span style="color:{FG}">sw secret set DATABASE_URL --app shop-api</span>', '  value (hidden)  ••••••••••••••••••••',
                         f'  sealed to app-1 · key …d41c · <span style="color:{FG}">proposal 9p3xq2we created</span>'], title='terminal'),
                   div(f'font-size:12px;color:{DIM}', 'There is no field on this page for a secret value, on purpose. A value typed into a page would reach Horizon in clear text.')),
               'Set a secret', 'In your terminal', 'term', flex='2 1 420px')
    row1 = div('display:flex;flex-wrap:wrap;gap:16px;align-items:stretch', ter, how)
    sealed = lambda h: span(f'display:inline-flex;align-items:center;gap:8px;font:400 12px {MONO};color:{MUT}', icon('lock', 13), '●●●●●●●●●●', span(f'color:{DIM}', 'sealed · ' + h))
    rows = [
        [mono('NODE_ENV', FG), pill('Plain', 'mute', False), mono('production', MUT), span(f'color:{MUT}', '6 d ago'), btn('Propose change', 'sec', x='height:28px;padding:0 10px')],
        [mono('LOG_LEVEL', FG), pill('Plain', 'mute', False), mono('info', MUT), span(f'color:{MUT}', '12 d ago'), btn('Propose change', 'sec', x='height:28px;padding:0 10px')],
        [mono('PORT', FG), pill('Plain', 'mute', False), mono('8080', MUT), span(f'color:{MUT}', '12 d ago'), btn('Propose change', 'sec', x='height:28px;padding:0 10px')],
        [mono('DATABASE_URL', FG), pill('Secret', 'white', False), sealed('3f9a…c0'), span(f'color:{MUT}', '3 d ago'), btn('Rotate in terminal', 'sec', x='height:28px;padding:0 10px')],
        [mono('BILLING_API_KEY', FG), pill('Secret', 'white', False), sealed('a07c…91'), span(f'color:{MUT}', '31 d ago'), btn('Rotate in terminal', 'sec', x='height:28px;padding:0 10px')],
        [mono('SESSION_SECRET', FG), pill('Secret', 'white', False), sealed('51be…7d'), span(f'color:{MUT}', '31 d ago'), btn('Rotate in terminal', 'sec', x='height:28px;padding:0 10px')],
    ]
    tbl = card_flush(table(['Name', 'Kind', 'Value', 'Updated', 'Action'], rows, [22, 10, 34, 12, 22]), 'Variables', '6 for production · plain values are visible, secrets never are', 'lock',
                     right=btn('Reveal plain values', 'sec', 'eye'))
    return shell('projects', app_crumbs(), [head, row1, tbl], menu=app_menu('env'), right=app_right())


PAGES = [
    ('Projects', 'Projects', projects, 1000),
    ('NewResource', 'New resource', new_resource, 1100),
    ('App', 'shop-api', app_overview, 1000),
    ('AppDeployments', 'shop-api deployments', app_deployments, 1000),
    ('AppEnv', 'shop-api environment', app_env, 1000),
]
