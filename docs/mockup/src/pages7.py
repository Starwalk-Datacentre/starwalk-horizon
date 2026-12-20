"""Screens the first design pass left out, part 2: the front door when something goes wrong. Sign in, activation, and the
setup wizard when a value is refused, a check fails, Horizon does not start, or setup is done. Each follows a contract:
C7 (access, section 6 and 7), C9 (the setup program, section 8) and the host checks of C9 5.2.
Made up names only. No script anywhere."""
from kit import *
from parts import *
from forms import *
from pages5 import page, site_header, site_footer, column, chip_box, aside_card, urlchip, SITE, ADDR, PORT


def cap(t):
    return div(f'font:500 11px {MONO};letter-spacing:.1em;color:{DIM};margin-bottom:10px;text-transform:uppercase', t)


def banner(tone, title, text=''):
    c = TONE[tone]
    ic = {'bad': 'warn', 'warn': 'clock', 'info': 'help', 'ok': 'check'}.get(tone, 'warn')
    return div(f'display:flex;gap:12px;padding:12px 14px;border:1px solid {rgba(c, .35)};border-radius:10px;background:{rgba(c, .07)}',
               span(f'color:{c};margin-top:1px;display:flex', icon(ic, 16)),
               div('min-width:0', div('font-size:13px;font-weight:600', title), div(f'font-size:13px;color:{MUT};margin-top:2px;line-height:1.5', text) if text else ''))


def cert_row2(sub, tone='ok'):
    c = TONE[tone]
    return div(f'display:flex;align-items:center;gap:12px;padding:12px 14px;border:1px solid {rgba(c, .3)};border-radius:10px;background:{rgba(c, .06)}',
               span(f'color:{c};display:flex', icon('shield', 18)),
               div('min-width:0;line-height:1.4', div('font-size:13px;font-weight:600', 'Certificate accepted'),
                   div(f'font:400 12px {MONO};color:{MUT};overflow-wrap:anywhere', sub)))


def door(title, sub, *kids):
    """The card of the front door: the sign in and activation pages."""
    return div(f'background:{SURF};border:1px solid {LINE};border-radius:14px;padding:30px;display:flex;flex-direction:column;gap:18px;box-sizing:border-box;min-width:0;flex:1',
               div('display:flex;align-items:center;gap:10px', logo(22), span(f'font:600 13px {MONO};letter-spacing:.3em', 'EXAMPLE-ORG')),
               div('', el('h2', 'margin:0;font-size:24px;line-height:1.2;font-weight:600;letter-spacing:-.03em', title), div(f'margin-top:6px;color:{MUT};font-size:14px', sub)),
               *kids)


def slot(caption, body, maxw=420):
    return div(f'flex:1 1 360px;max-width:{maxw}px;min-width:0;display:flex;flex-direction:column', cap(caption), body)


def full_btn(text, off=False):
    return btn(text, 'pri', x='width:100%;height:40px;' + ('opacity:.4;cursor:not-allowed;' if off else ''))


def small(t):
    return div(f'font-size:12px;color:{DIM};line-height:1.5', t)


def gallery(*kids, gap='36px 32px'):
    return div(f'display:flex;flex-wrap:wrap;gap:{gap};justify-content:center;align-items:stretch', *kids)


# ------------------------------------------------------------------ sign in, when it goes wrong (C7 7.2)
def sign_in_problems():
    chips = [chip_box(icon('lock', 13, DIM), SITE, c=FG), chip_box(icon('check', 13, GREEN, 2.4), 'Certificate accepted')]
    sub = 'Your certificate got you this far. Now prove it is you.'
    foot = small('Lost your certificate or your password? Ask an admin. There is no reset by email.')
    ok_cert = cert_row2('admin-ops · example-org access CA · 363 days left')

    def user(off=False):
        return f_input('Username', 'admin-ops', 'From your certificate.', mono_=True, h=40, off=off)

    def pw(**k):
        return f_input('Password', 'xxxxxxxxxxxxxxxx', typ='password', h=40, **k)
    wrong = door('Sign in', sub, banner('bad', 'That did not work', 'Check your password and try again. Five wrong tries lock sign in for 15 minutes.'), ok_cert, user(), pw(bad=True), full_btn('Sign in'), foot)
    locked = door('Sign in', sub, banner('warn', 'Sign in is locked', 'Five wrong passwords in 15 minutes. It opens again at 15:02 UTC. If you lost your password, ask an admin.'), ok_cert,
                  user(True), pw(off=True), full_btn('Locked until 15:02 UTC', True), foot)
    busy = door('Sign in', sub, banner('warn', 'Too many attempts right now', 'This server has had many wrong passwords in the last minute. Wait 40 seconds, then try again.'), ok_cert,
                user(), pw(), full_btn('Try again in 40 seconds', True), foot)
    ended = door('Sign in', sub, banner('info', 'You were signed out', 'A session ends after 30 minutes without use, and after 12 hours in all. Sign in again to carry on.'), ok_cert, user(), pw(), full_btn('Sign in'), foot)
    ending = door('Sign in', sub, cert_row2('admin-ops · example-org access CA · 6 days left', 'warn'), user(), pw(), full_btn('Sign in'),
                  small('Your certificate ends soon. After you sign in, the page offers a new package.'))
    never = aside_card('What this page never does', [
        ('It never says which part was wrong', 'The message for a wrong password is always the same, and it takes the same time either way.'),
        ('It never opens without a certificate', 'A browser without one is refused before it sees this page. These states appear only to people who hold one.'),
        ('It never offers a reset by email', 'There is none. An admin makes a new code, or root on the Horizon host runs swh recover.')], 'lock')
    body = column(gallery(slot('Wrong password', wrong), slot('Locked for 15 minutes', locked), slot('Too many attempts on this server', busy),
                          slot('Session ended', ended), slot('Certificate ending soon', ending), slot('The rules behind them', div('flex:1;display:flex;flex-direction:column', never))), maxw=1440)
    return page(site_header('Sign in, when it goes wrong', chips), body, site_footer('Each message is the same for everyone. It says no more than it must.'), 600)


# ------------------------------------------------------------------ activation, when it goes wrong (C7 6)
def activation_problems():
    chips = [chip_box(icon('lock', 13, DIM), SITE, c=FG), chip_box(icon('check', 13, GREEN, 2.4), 'Certificate accepted')]
    sub = 'Your admin gave you a code. Use it once, then choose your own password.'
    foot = small('Your admin never sees your password.')
    cert = cert_row2('admin-kim · example-org access CA · 365 days left')
    wrong = door('Activate your account', sub, cert,
                 f_input('Activation code', 'K7Q2-M9XQ', mono_=True, h=40, err='That code did not work. 4 tries left.'),
                 f_input('Choose a password', 'xxxxxxxxxxxxxxxx', typ='password', h=40), full_btn('Activate and sign in'), foot)
    void = door('Activate your account', sub,
                banner('bad', 'This code can no longer be used', 'It was used already, it is more than 24 hours old, or it was tried wrongly 5 times. Ask an admin for a new one. Your certificate is fine.'), cert,
                f_input('Activation code', 'K7Q2-M9XP', mono_=True, h=40, off=True), f_input('Choose a password', '', typ='password', h=40, off=True),
                full_btn('Activate and sign in', True), foot)

    def rule(ok, t):
        return div('display:flex;gap:10px;align-items:center;font-size:13px', icon('check', 14, GREEN, 2.4) if ok else icon('x', 14, RED, 2.4), span(f'color:{MUT if ok else FG}', t))
    refused = door('Activate your account', sub, cert,
                   f_input('Activation code', 'K7Q2-M9XP', mono_=True, h=40, ok=True),
                   div('display:flex;flex-direction:column;gap:12px', f_input('Choose a password', 'xxxxxxxxxxxx', typ='password', h=40, err='That password is on the list of the 10,000 most common ones.'),
                       div(f'display:flex;flex-direction:column;gap:8px;padding:12px 14px;border:1px solid {LINE};border-radius:10px;background:{SURF2}',
                           rule(True, '12 to 128 characters'), rule(False, 'Not one of the 10,000 most common passwords'), rule(True, 'Not your username'))),
                   full_btn('Activate and sign in'), foot)

    def point(ic, t, s):
        return div('flex:1 1 260px;display:flex;gap:12px', span(f'color:{DIM};margin-top:2px;display:flex', icon(ic, 16)),
                   div('', div('font-size:13px;font-weight:600', t), div(f'font-size:13px;color:{MUT};margin-top:2px', s)))
    strip = div(f'display:flex;flex-wrap:wrap;gap:20px 32px;padding-top:28px;border-top:1px solid {LINE}',
                point('key', 'The code', '8 characters in two groups of four. Capitals and the hyphen do not matter when you type it.'),
                point('clock', 'One use, 24 hours, 5 tries', 'After that it is void, and the admin makes a new one. Your certificate stays.'),
                point('lock', 'Only on your certificate', 'It is accepted only on a connection that holds the certificate it was made for.'),
                point('shield', 'Your password stays yours', 'It is hashed here. Your admin never sees it, and cannot read it back.'))
    body = column(gallery(slot('Code wrong', wrong), slot('Code no longer valid', void), slot('Password refused', refused)), strip, maxw=1440)
    return page(site_header('Activation, when it goes wrong', chips), body, site_footer('A new person is pending until they activate. A used or void code is replaced by an admin.'), 600)


# ------------------------------------------------------------------ the setup wizard, when a value is refused (C9 8, C7 7.2)
def panel(caption, *kids, basis='1 1 560px'):
    return div(f'flex:{basis};min-width:0;display:flex;flex-direction:column', cap(caption),
               div(f'background:{SURF};border:1px solid {LINE};border-radius:14px;padding:26px;display:flex;flex-direction:column;gap:18px;box-sizing:border-box;flex:1', *kids))


def p_title(t, sub=''):
    return div('', el('h2', 'margin:0;font-size:20px;line-height:1.25;font-weight:600;letter-spacing:-.025em', t),
               div(f'margin-top:6px;color:{MUT};font-size:14px;max-width:62ch;line-height:1.5', sub) if sub else '')


def check2(ok, title, sub, fix=None):
    mark = icon('check', 15, GREEN, 2.4) if ok else icon('x', 15, RED, 2.4)
    return div(f'display:flex;align-items:flex-start;gap:12px;padding:10px 16px;border-top:1px solid {LINE}', span('margin-top:3px;display:flex', mark),
               div('flex:1;min-width:0;display:flex;flex-direction:column;gap:8px', div('', span('font-size:13px;font-weight:500', title + ' '), span(f'font-size:13px;color:{MUT}', sub)),
                   cmd(fix) if fix else ''))


def spinner():
    return span(f'display:inline-block;width:15px;height:15px;border-radius:50%;border:2px solid {LINE3};border-top-color:{FG};animation:spin 1s linear infinite;box-sizing:border-box;flex:none')


def unit_row(name, state):
    mark, label = {'ok': (icon('check', 15, GREEN, 2.4), pill('Started', 'ok')), 'wait': (spinner(), pill('Starting', 'mute')), 'bad': (icon('x', 15, RED, 2.4), pill('Failed', 'bad'))}[state]
    return div(f'display:flex;align-items:center;gap:12px;padding:10px 16px;border-top:1px solid {LINE}', span('width:15px;display:flex;justify-content:center', mark),
               span(f'font:400 13px {MONO}', name), span('margin-left:auto', label))


def box(head, *rows):
    return div(f'border:1px solid {LINE};border-radius:12px;overflow:hidden', div(f'padding:12px 16px;font-size:13px;font-weight:600;background:{SURF2}', head), *rows)


def nav_row(back=True, label='Continue', off=False):
    return div(f'display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding-top:18px;border-top:1px solid {LINE}',
               btn('Back', 'ghost') if back else '',
               div('margin-left:auto', btn(label, 'pri', rt='arrow', x='opacity:.4;cursor:not-allowed;' if off else '')))


def setup_refused():
    chips = [chip_box(icon('link', 13, DIM), f'localhost:{PORT}', span(f'color:{DIM}', 'through your SSH tunnel'), c=FG)]
    code = panel('The setup code is wrong',
                 p_title('That code was not accepted', 'The setup link has a code in it. Use the link the installer printed, or type the code here.'),
                 f_input('Setup code', '7K2F9QXN', mono_=True, h=40, err='Not accepted. 3 tries left. After 5 wrong codes the setup program stops, and you run the installer again.'),
                 btn('Try again', 'pri', x='align-self:flex-start;'), small('The installer printed the code once. It is never logged.'))
    password = panel('Step 2, a password is refused',
                     p_title('Create your login', 'This is the second layer. To get in, someone needs your certificate and this login.'),
                     f_input('Username', 'admin-ops', 'Also the name on your certificate.', mono_=True, h=40),
                     f_input('Password', 'xxxxxxxxx', typ='password', h=40, err='Use at least 12 characters. This one has 9.'),
                     f_input('Confirm password', 'xxxxxxxxxxxx', typ='password', h=40, err='The two passwords are not the same.'),
                     small('12 to 128 characters. Not one of the 10,000 most common passwords. Not your username.'), nav_row(True, 'Continue', True))
    port = panel('Step 3, a port is in use',
                 p_title('How will you reach Horizon?', 'The certificate is made for this address. Use the one you will type in your browser.'),
                 f_input('Address of Horizon', ADDR, mono_=True, h=40),
                 cols(f_input('Port for people', '8443', mono_=True, h=40, err='Another program uses 8443 (nginx). Choose another port, or stop it.'),
                      f_input('Port for servers', '9443', mono_=True, h=40, tail=pill('Free', 'ok')), min_w=200), nav_row(True, 'Continue', True))
    checks = panel('Step 3, a check failed',
                   p_title('Checked by the installer', 'A failed check says what to fix. Run the command, then check again.'),
                   box('Checked by the installer',
                       check2(False, 'Clock', 'is not in sync, so certificates could fail on time.', 'sudo timedatectl set-ntp true'),
                       check2(True, 'Disk', '41 GB free'),
                       check2(False, 'Containers', 'need uidmap and dbus-user-session before apps can run here.', 'sudo apt install uidmap dbus-user-session')),
                   div(f'display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding-top:18px;border-top:1px solid {LINE}', btn('Back', 'ghost'),
                       div('margin-left:auto;display:flex;gap:10px', btn('Check again', 'sec', 'refresh'), btn('Continue', 'pri', rt='arrow', x='opacity:.4;cursor:not-allowed;'))),
                   small('The clock must be right to go on. Missing container tools only change the choice in step 4.'))
    key = panel('Step 4, a software key is refused',
                p_title('Where will your apps run?', 'You can add more servers later, whichever you pick.'),
                f_input('Your signing key', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEx3vQ admin-ops', mono_=True, h=40,
                        err='This is a software key. Setup takes only a security key, which starts with sk-ssh-ed25519@openssh.com.'),
                banner('info', 'Software keys can be turned on later', 'Root on this machine can switch them on, for trying things out. Every approval made with one is labelled as such.'),
                nav_row(True, 'Continue'))

    def opt(title, tag, text, on=False, off=False):
        bd = FG if on else LINE2
        return div(f'flex:1 1 220px;min-width:0;padding:16px;border:1px solid {bd};border-radius:12px;background:{SURF2};display:flex;flex-direction:column;gap:8px;'
                   + ('opacity:.55;' if off else '') + (f'box-shadow:0 0 0 1px {FG};' if on else ''),
                   div('display:flex;align-items:center;justify-content:space-between;gap:8px', span('font-size:14px;font-weight:600', title), tag),
                   div(f'font-size:13px;color:{MUT};line-height:1.5', text))
    machine = panel('Step 4, this machine cannot run apps yet',
                    p_title('Where will your apps run?', 'You can add more servers later, whichever you pick.'),
                    div('display:flex;flex-wrap:wrap;gap:12px',
                        opt('This machine', pill('Not available', 'warn'), 'Try it out, small setups. It needs rootless Podman, uidmap and dbus-user-session, and some are missing.', off=True),
                        opt('Another server', pill('Chosen', 'white', False), 'This machine only runs Horizon. You run one command on your own computer to add the server.', on=True)),
                    banner('warn', 'The installer adds no system packages', 'To run apps on this machine, install them as root, then come back to this step:'),
                    cmd('sudo apt install podman uidmap dbus-user-session passt'), nav_row(True, 'Continue'))
    body = column(gallery(code, password, port, checks, key, machine, gap='36px 28px'), maxw=1440)
    return page(site_header('Setup, when it stops', chips), body, site_footer('Nothing on this page is reachable from the network. Setup closes for good when you finish it.'), 600)


# ------------------------------------------------------------------ setup steps 5 and 6, going live and finishing (C9 8)
def ring_ok(size=44):
    return div(f'width:{size}px;height:{size}px;border-radius:50%;background:{rgba(GREEN, .12)};border:1px solid {rgba(GREEN, .4)};display:flex;align-items:center;justify-content:center;color:{GREEN};flex:none',
               icon('check', int(size * .5), None, 2.4))


def setup_golive():
    chips = [chip_box(icon('link', 13, DIM), f'localhost:{PORT}', span(f'color:{DIM}', 'through your SSH tunnel'), c=FG)]
    live = panel('Step 5, going live',
                 p_title('Making your access package', 'Horizon is being made ready on its real address. This takes a few seconds. Keep this page open.'),
                 box('What is happening',
                     check2(True, 'Certificates made', 'for both CAs, the two listeners and your package.'),
                     check2(True, 'Files written', 'for the units that run Horizon.'),
                     unit_row('starwalk-horizon-web', 'ok'), unit_row('starwalk-horizon-agent', 'ok'), unit_row('starwalk-horizon-parse', 'wait')))
    failed = panel('Step 5, Horizon did not start',
                   p_title('Horizon did not start', 'Setup cannot go on until it does.'),
                   box('What happened', unit_row('starwalk-horizon-web', 'ok'), unit_row('starwalk-horizon-agent', 'bad'), unit_row('starwalk-horizon-parse', 'ok')),
                   banner('bad', 'One unit failed', 'As root on this machine, run swh doctor. It checks the units, ports and files, and says what to fix.'), cmd('sudo swh doctor'),
                   div(f'display:flex;gap:10px;padding-top:18px;border-top:1px solid {LINE}', btn('Back', 'ghost'), div('margin-left:auto', btn('Check again', 'sec', 'refresh'))))
    once = panel('Step 5, the package was already offered',
                 p_title('The package was offered once', 'It is not kept on this machine, and its passphrase is not stored.'),
                 banner('warn', 'If you did not save it, make a new one', 'Go back one step. Going back repeats this step, makes a new package, and voids the one you did not save.'),
                 div(f'display:flex;gap:10px;padding-top:18px;border-top:1px solid {LINE}', btn('Back', 'sec'), div('margin-left:auto', btn('I have imported it', 'pri', rt='arrow'))))
    back = panel('Going back after step 5',
                 p_title('Go back and change the address?', 'A change to the organisation or the address repeats step 5.'),
                 div('display:flex;flex-direction:column;gap:10px', effect('x', 'The package you made is void', 'It stops working. Delete it, and import the new one.', RED),
                     effect('refresh', 'A new package is made', 'With a new key and a new passphrase, shown once.'), effect('server', 'Horizon restarts on the new address', 'This works until you finish. After that, there is no way back.')),
                 div(f'display:flex;gap:10px;padding-top:18px;border-top:1px solid {LINE}', div('margin-left:auto;display:flex;gap:10px', btn('Stay here', 'sec'), btn('Go back', 'pri', rt='arrow'))))
    signed = panel('Step 6, the first sign in worked',
                   div('display:flex;align-items:center;gap:16px', ring_ok(), p_title('admin-ops signed in', 'The certificate works on the real address.')),
                   box('The sign in', kv([('When', '14:40 UTC'), ('From', '10.0.0.9'), ('Certificate', '5c1e…9a02')], 110)),
                   div(f'display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding-top:18px;border-top:1px solid {LINE}', btn('Back', 'ghost'),
                       div('margin-left:auto;display:flex;align-items:center;gap:14px', span(f'font-size:12px;color:{DIM}', 'Closes setup for good'), btn('Finish setup', 'pri', rt='arrow'))))
    done = panel('Finished',
                 div('display:flex;align-items:center;gap:16px', ring_ok(), p_title('Setup is finished and closed', 'It cannot start again without root on this machine.')),
                 div('', div('font-size:13px;color:' + MUT + ';margin-bottom:8px', 'Horizon is running at'), urlchip(SITE)),
                 div('display:flex;flex-direction:column;gap:10px', effect('globe', 'Open it in the browser that holds your certificate', 'Choose the certificate admin-ops when the browser asks.'),
                     effect('link', 'Close the SSH tunnel', 'This page has served its purpose. It is gone for good.')),
                 div(f'display:flex;gap:10px;padding-top:18px;border-top:1px solid {LINE}', div('margin-left:auto', btn('Open Horizon', 'pri', 'ext', href='FirstRun.dc.html'))))
    body = column(gallery(live, failed, once, back, signed, done, gap='36px 28px'), maxw=1440)
    return page(site_header('Setup, going live and finishing', chips), body, site_footer('Nothing on this page is reachable from the network. Setup closes for good when you finish it.'), 600)


PAGES = [
    ('SignInProblems', 'Sign in, when it goes wrong', sign_in_problems, 1200),
    ('ActivationProblems', 'Activation, when it goes wrong', activation_problems, 1200),
    ('SetupRefused', 'Setup, when it stops', setup_refused, 1900),
    ('SetupGoLive', 'Setup, going live and finishing', setup_golive, 1700),
]
