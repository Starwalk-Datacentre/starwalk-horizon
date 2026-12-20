"""Screens the first design pass left out, part 1: the forms that propose a deploy and a removal, removing a server, and
renewing a certificate. Each follows a contract: C2 (the intent), C7 (access) and C8 (the proposal API).
Made up names only: example-org, admin-ops, shop-api, app-1, 10.0.0.x. No script anywhere."""
from kit import *
from parts import *
from forms import *
from pages2 import app_menu, app_right
from pages3 import server_menu
from pages5 import os_col


def res_crumbs(app, last):
    return [crumb('example-org'), crumb('shop'), crumb('production'), crumb(app), crumb(last, False)]


def expires_seg():
    return f_seg('Expires', [('In 1 hour', True), ('4 hours', False), ('12 hours', False), ('24 hours', False)],
                 'People must sign before then. The policy allows up to 24 hours.')


# ------------------------------------------------------------------ propose a deploy (C2 deploy, C8 proposals)
def propose_deploy():
    head = page_head('Propose a deploy',
                     'Say what should run. This makes a proposal and nothing more. It runs only after enough hardware keys have signed it and the server has checked its own policy.',
                     over='shop-api · production')
    prefill = div(f'display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:10px 14px;border:1px solid {LINE2};border-radius:10px;background:{SURF2};font-size:13px;color:{MUT}',
                  span(f'color:{FG};display:flex', icon('refresh', 15)), span('', 'Prefilled from the running version, ', mono('v57', FG, 12), '. Change what differs.'),
                  span('margin-left:auto', chip('this becomes v58')))
    where = sect('Where', None,
                 cols(f_select('Server', 'app-1', 'Reporting, policy v7'), f_input('App', 'shop-api', 'A new name makes a new app on this server.', mono_=True)),
                 f_seg('Environment', [('production', True), ('staging', False)], 'The policy on app-1 sets how many signers each environment needs.'))
    runs = sect('What runs', 'By digest only. The server pulls the image from a registry its policy names.',
                f_input('Image', 'registry.example.com/shop/api@sha256:1c7d…b90', 'A tag can move, so tags are refused. app-1 allows registry.example.com.', mono_=True, tail=pill('Allowed', 'ok')),
                cols(f_input('Container port', '8080', 'The app listens here. app-1 publishes it on 127.0.0.1 only.', mono_=True),
                     f_select('Health check', 'HTTP', 'The server runs it from the host and GETs the path. 200 to 399 is healthy.'),
                     f_input('Path', '/healthz', 'Starts with a slash, no query.', mono_=True), min_w=150))
    limits = sect('Limits', 'A server never gives an app more than its policy allows.',
                  cols(f_input('Memory (MB)', '512', 'Up to 512 on app-1. This is the default.', mono_=True),
                       f_input('CPU (millicores)', '1000', 'Optional. 1000 is one core. 50 to 64000.', mono_=True),
                       f_input('Wait (seconds)', '30', 'For the health check to pass. 1 to 600.', mono_=True), min_w=150))
    signers = sect('For the people who sign', None, f_input('Reason', 'fix: retry on 503 from billing', 'One line. The people who sign read it.'), expires_seg())
    foot = div(f'display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding-top:20px;border-top:1px solid {LINE}',
               span(f'font-size:12px;color:{DIM}', 'app-1 needs 2 different signers in production.'),
               div('margin-left:auto;display:flex;gap:10px', btn('Cancel', 'ghost', href='App.dc.html'), btn('Propose deploy', 'pri', 'upload', href='Proposals.dc.html')))
    form = card(div('display:flex;flex-direction:column;gap:22px', prefill, where, runs, limits, signers, foot), pad='26px', x='flex:3 1 520px')
    nxt = card(rail([('now', 'Proposal made', 'Horizon writes it down. Nothing runs yet.', ''),
                     ('todo', 'People sign', 'In their terminal, with sw approve, a hardware key and a touch.', ''),
                     ('todo', 'app-1 verifies', 'It checks every signature against its own policy.', ''),
                     ('todo', 'Deploy and check', 'It starts v58 beside v57, checks health, switches, and puts v57 back if a check fails.', '')], 14),
               'What happens next', None, 'play')
    pol = card(div('', kv([('Policy', 'v7, reported 9 s ago'), ('Production', '2 different signers'), ('Staging', '1 signer'), ('Registry', 'registry.example.com'),
                           ('Memory', 'up to 512 MB for this app'), ('Valid for', 'up to 24 hours')], 96),
                   div(f'margin-top:12px;font-size:12px;color:{DIM}', 'Horizon cannot widen these. A proposal outside them is refused by app-1.')),
               'Policy on app-1', 'Set by the owner of the server', 'sliders')
    side = div('flex:2 1 280px;min-width:0;display:flex;flex-direction:column;gap:16px', nxt, pol)
    row = div('display:flex;flex-wrap:wrap;gap:20px;align-items:flex-start', form, side)
    refused = card(cols(
        f_input('Image', 'registry.example.com/shop/api:latest', err='Use a digest, such as name@sha256:… A tag can move.', mono_=True),
        f_input('Image', 'registry.example.net/shop/api@sha256:1c7d…b90', err='registry.example.net is not allowed on app-1.', mono_=True),
        f_input('Memory (MB)', '768', err='At most 512 on app-1.', mono_=True),
        f_input('App', 'Shop API', err='Use lowercase letters, digits and hyphens, up to 40.', mono_=True), min_w=330),
        'When a value is refused', 'Horizon checks the format and the limits it knows from the policy. app-1 checks everything again, and its answer is final.', 'warn')
    return shell('projects', res_crumbs('shop-api', 'Propose deploy'), [head, row, refused], menu=app_menu('deploys'), right=app_right())


# ------------------------------------------------------------------ propose a removal (C2 remove)
def propose_remove():
    head = page_head('Remove shop-worker',
                     'This makes a proposal to remove the app from app-2. It runs only after enough hardware keys have signed it and app-2 has checked its own policy.',
                     over='shop-worker · danger zone')
    does = card(div('', effect('x', 'Stops the app and removes its containers', 'The app is down from the moment app-2 applies the proposal.'),
                    effect('trash', 'Removes its units, its images and its system user', 'The user’s home folder goes with them, and so does the app’s log file.'),
                    effect('net', 'Frees its port on app-2', 'The port can go to another app.'),
                    effect('log', 'Keeps the record of the app and its receipts', 'The audit log still shows what was deployed and who signed it.')),
                'What a removal does on app-2', None, 'trash')
    keep = callout('shield', 'Version 1 apps keep no data on the server',
                   'They have no data directory, volume or mount. After a removal, app-2 holds nothing of the app except its record and its receipts.')
    summary = kv([('App', 'shop-worker'), ('Server', 'app-2'), ('Environment', 'production'), ('Running', 'v12'), ('Needs', '2 different signers, policy v7')], 100)
    form = card(div('display:flex;flex-direction:column;gap:20px', summary,
                    f_input('Type the app name to confirm', 'shop-worker', 'This stops a removal made by accident.', mono_=True),
                    f_input('Reason', 'replaced by shop-jobs', 'One line. The people who sign read it.'), expires_seg(),
                    div(f'display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding-top:20px;border-top:1px solid {LINE}',
                        div('margin-left:auto;display:flex;gap:10px', btn('Cancel', 'ghost', href='App.dc.html'), danger_btn('Propose removal', 'trash')))),
                'Ask for the removal', None, 'edit', pad='26px')
    left = div('flex:3 1 520px;min-width:0;display:flex;flex-direction:column;gap:16px', does, keep, form)
    nxt = card(rail([('now', 'Proposal made', 'Horizon writes it down. Nothing is removed yet.', ''),
                     ('todo', 'People sign', 'In their terminal, with sw approve, a hardware key and a touch.', ''),
                     ('todo', 'app-2 verifies', 'It checks every signature against its own policy.', ''),
                     ('todo', 'app-2 removes it', 'The steps on the left, then a receipt that the audit log shows.', '')], 14),
                'What happens next', None, 'play')
    who = card(kv([('You', 'admin-ops, Admin'), ('May propose', 'Admins and Operators'), ('May sign', 'whoever app-2’s policy names')], 100), 'Who can do this', None, 'users')
    side = div('flex:2 1 280px;min-width:0;display:flex;flex-direction:column;gap:16px', nxt, who)
    row = div('display:flex;flex-wrap:wrap;gap:20px;align-items:flex-start', left, side)
    crumbs_ = [crumb('example-org'), crumb('shop'), crumb('production'), crumb('shop-worker'), pill('Running', 'ok', True, 'height:26px')]
    return shell('projects', crumbs_, [head, row], menu=app_menu('danger'), right=app_right())


# ------------------------------------------------------------------ remove a server (C8 revoking a node)
def remove_server():
    head = page_head('Remove app-1 from Horizon', 'This cuts app-1 off from Horizon. The apps on it keep running.', over='app-1 · operations')
    does = card(div('', effect('lock', 'Its certificates are cancelled', 'Horizon puts the current and the previous certificate of app-1 on the denylist, and ends its session now.'),
                    effect('cube', 'Its apps keep running', 'shop-api and its job carry on. app-1 still refuses anything that was not signed.'),
                    effect('link', 'The name stays taken', 'To enrol app-1 again, an Admin runs sw node add with --replace.'),
                    effect('net', 'Nothing more can reach it from Horizon', 'Proposals for app-1 cannot be delivered until it is enrolled again.')),
                'What removing a server does', None, 'server')
    form = card(div('display:flex;flex-direction:column;gap:20px',
                    f_input('Type the server name to confirm', 'app-1', 'This stops a removal made by accident.', mono_=True),
                    div(f'display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding-top:20px;border-top:1px solid {LINE}',
                        span(f'font-size:12px;color:{DIM}', 'Only an Admin can do this. It takes access away, so it needs no hardware key.'),
                        div('margin-left:auto;display:flex;gap:10px', btn('Cancel', 'ghost', href='Server.dc.html'), danger_btn('Remove app-1 from Horizon', 'trash')))),
                'Confirm', None, 'edit', pad='26px')
    left = div('flex:3 1 520px;min-width:0;display:flex;flex-direction:column;gap:16px', does, form)
    root = card(div('display:flex;flex-direction:column;gap:12px', div(f'font-size:13px;color:{MUT}', 'Root on the Horizon host can do the same when the web pages are not available.'), cmd('swh node revoke app-1')),
                'Without the web', None, 'term')
    after = card(div('display:flex;flex-direction:column;gap:10px', div(f'font-size:13px;color:{MUT}', 'Run this on your own computer, as an Admin, to bring the server back:'),
                     cmd('sw node add you@10.0.0.31 --name app-1 --replace')),
                 'To enrol it again', 'Horizon keeps its records and replaces its certificate', 'refresh')
    side = div('flex:2 1 280px;min-width:0;display:flex;flex-direction:column;gap:16px', root, after)
    row = div('display:flex;flex-wrap:wrap;gap:20px;align-items:flex-start', left, side)
    crumbs_ = [crumb('example-org'), crumb('Servers'), crumb('app-1'), pill('Reporting', 'ok', True, 'height:26px')]
    return shell('servers', crumbs_, [head, row], menu=server_menu('remove'), right=btn('Actions', 'pri', rt='chev'))


# ------------------------------------------------------------------ renew a certificate (C7 section 9)
def renew():
    head = page_head('Make a new access package', 'Your certificate ends in 6 days. Make a new package now, so that you can still sign in. The old one keeps working until it ends.',
                     over='Access · admin-ops')
    late = callout('warn', 'Your certificate ends on 26 December',
                   'After that your browser can no longer reach Horizon. A browser cannot install a certificate by itself, so this takes a few minutes of your time.', 'warn')
    imp = div('display:flex;flex-wrap:wrap;gap:12px',
              os_col('macOS', ['Double click the file.', 'Enter the passphrase. Keychain Access opens.', 'Both certificates stay. Use the new one from now on.']),
              os_col('Windows', ['Double click the file.', 'Choose Current User and enter the passphrase.', 'Leave the access CA root as it is. It has not changed.']),
              os_col('Linux and Firefox', ['Open Settings, then Privacy and Security, then View Certificates.', 'Import the file under Your Certificates.', 'Restart the browser.']))
    pack = card(div('display:flex;flex-direction:column;gap:20px',
                    access_pass('admin-ops', 'example-org · Admin', [('VALID FOR', '365 days'), ('NEW SERIAL', '8d02…c4e1'), ('REPLACES', '5c1e…9a02')],
                                'starwalk-access-admin-ops.p12', '3.4 KB · certificate and key', 'tulip-anchor-river-mosaic-pine'),
                    div('', div('font-size:13px;font-weight:600;margin-bottom:10px', 'Import it'), imp)),
                'Your new package', 'Made just now, with a new key and a new passphrase', 'key', pad='24px', x='flex:3 1 520px')
    steps = card(rail([('done', 'You made the package', 'A new key and a new passphrase, made on this server. The key is wiped once you have downloaded it.', 'now'),
                       ('now', 'You import it', 'Your browser keeps both certificates for now.', ''),
                       ('todo', 'You sign in with the new one', 'The first time you do, the old certificate is cancelled, with the reason replaced.', ''),
                       ('todo', 'The old one ends', 'On 26 December, if it was not cancelled before.', '')], 14),
                 'What happens', None, 'play')
    ended = card(div('display:flex;flex-direction:column;gap:10px', div(f'font-size:13px;color:{MUT}', 'An Admin can make you a new package. Or root on the Horizon host can run:'),
                     cmd('swh recover admin-ops')),
                 'If it ends first', 'Nobody else can do this for you from the web', 'lock')
    side = div('flex:2 1 280px;min-width:0;display:flex;flex-direction:column;gap:16px', steps, ended)
    row = div('display:flex;flex-wrap:wrap;gap:20px;align-items:flex-start', pack, side)
    return shell('home', [crumb('example-org'), crumb('Access', False)], [head, late, row], who=('AO', 'admin-ops', 'example-org · cert 6 d'))


PAGES = [
    ('ProposeDeploy', 'Propose a deploy', propose_deploy, 1500),
    ('ProposeRemove', 'Propose a removal', propose_remove, 1300),
    ('RemoveServer', 'Remove a server', remove_server, 1000),
    ('Renew', 'Renew your certificate', renew, 1200),
]
