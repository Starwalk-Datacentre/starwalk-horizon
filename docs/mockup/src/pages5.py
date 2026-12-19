"""First run, sign in and people: the install terminal, the six setup screens, the first run home,
sign in, people and roles, adding a person and adding a server.
Made up names only: example-org, admin-ops, app-3, 10.0.0.x. No script anywhere."""
import random
from kit import *
from parts import *
from pages1 import dotgrid

ADDR = '10.0.0.5'
CODE = '7K2F9QXM'
PORT = 7443
TUNNEL = f'ssh -L {PORT}:127.0.0.1:{PORT} you@{ADDR}'
LINK = f'http://localhost:{PORT}/setup?code={CODE}'
SITE = f'https://{ADDR}:8443'


# ---------------------------------------------------------------- the frame the setup screens share
def starfield(h=430, seed=11, n=64):
    rnd = random.Random(seed)
    pts = ''
    for _ in range(n):
        x, y = rnd.uniform(0, 100), rnd.uniform(0, 100)
        r = rnd.choice([.6, .8, 1.0, 1.3, 1.7])
        o = rnd.choice([.2, .3, .45, .6])
        pts += f'<circle cx="{x:.2f}%" cy="{y:.2f}%" r="{r}" fill="#fff" fill-opacity="{o}"/>'
    return (f'<svg aria-hidden="true" width="100%" height="{h}" style="position:absolute;left:0;top:0;z-index:0;pointer-events:none;'
            f'-webkit-mask-image:linear-gradient(to bottom,#000,transparent);mask-image:linear-gradient(to bottom,#000,transparent)">{pts}</svg>')


def chip_box(*kids, c=MUT):
    return span(f'display:inline-flex;align-items:center;gap:8px;height:28px;padding:0 10px;border:1px solid {LINE2};border-radius:8px;'
                f'background:{SURF};font:400 12px {MONO};color:{c};white-space:nowrap', *kids)


def site_header(label, chips=''):
    left = div('display:flex;align-items:center;gap:12px', logo(22), span(f'font:600 14px {MONO};letter-spacing:.3em', 'STARWALK'),
               span(f'width:1px;height:18px;background:{LINE2}'), span(f'font-size:13px;color:{MUT}', label))
    return el('header', f'position:relative;z-index:2;display:flex;align-items:center;gap:16px;flex-wrap:wrap;min-height:56px;box-sizing:border-box;'
              f'padding:8px 32px;border-bottom:1px solid {LINE}', [left, div('margin-left:auto;display:flex;gap:10px;flex-wrap:wrap', chips)])


def site_footer(text):
    return el('footer', f'position:relative;z-index:2;margin-top:auto;display:flex;align-items:center;gap:10px;flex-wrap:wrap;min-height:40px;'
              f'box-sizing:border-box;padding:8px 32px;border-top:1px solid {LINE};font:400 12px {MONO};color:{DIM}', [icon('lock', 13, DIM), text])


def page(header, body, footer, h=430):
    return div(f'position:relative;overflow:hidden;min-height:100vh;display:flex;flex-direction:column;background:{BG};color:{FG};'
               f'font-family:{SANS};font-size:14px;line-height:1.5;-webkit-font-smoothing:antialiased',
               starfield(h), dotgrid(300), header, body, footer)


def column(*kids, gap=32, maxw=1040):
    return div(f'position:relative;z-index:1;width:100%;max-width:{maxw}px;margin:0 auto;padding:36px 32px 56px;box-sizing:border-box;'
               f'display:flex;flex-direction:column;gap:{gap}px', *kids)


FOOT_SETUP = 'Nothing on this page is reachable from the network. Setup closes for good when you finish it.'
STEPS = ['Organisation', 'Login', 'Address', 'Apps', 'Access', 'Finish']


def star_mark(state, size=26):
    p = star_path(0, 0, 10)
    if state == 'done':
        inner = f'<path d="{p}" fill="{FG}"/>'
    elif state == 'now':
        inner = (f'<circle r="13" fill="#fff" fill-opacity=".08"/><circle r="12.4" fill="none" stroke="{LINE3}" stroke-width="1"/>'
                 f'<path d="{p}" fill="{FG}"/>')
    else:
        inner = f'<path d="{p}" fill="{BG}" stroke="{LINE3}" stroke-width="1.3" stroke-linejoin="round"/>'
    return f'<svg viewBox="-14 -14 28 28" width="{size}" height="{size}" aria-hidden="true" style="flex:none;overflow:visible">{inner}</svg>'


def stepper(cur):
    """Six stars joined by a line: the walk from the first star to the sign in."""
    cols = ''
    for i, name in enumerate(STEPS, 1):
        st = 'done' if i < cur else ('now' if i == cur else 'todo')
        cols += div('flex:1 1 0;min-width:0;display:flex;flex-direction:column;align-items:center;gap:10px;position:relative;z-index:1',
                    div(f'height:28px;display:flex;align-items:center;background:{BG};padding:0 10px', star_mark(st)),
                    div('text-align:center;line-height:1.35',
                        div(f'font:500 11px {MONO};letter-spacing:.08em;color:{DIM}', f'STEP {i}'),
                        div(f'font-size:13px;font-weight:{500 if st == "now" else 400};color:{FG if st != "todo" else MUT}', name)))
    unit = 100.0 / len(STEPS)
    left = unit / 2
    base = div(f'position:absolute;left:{left:.3f}%;right:{left:.3f}%;top:14px;border-top:1px dashed {LINE3};z-index:0')
    prog = div(f'position:absolute;left:{left:.3f}%;width:{(cur - 1) * unit:.3f}%;top:14px;border-top:1px solid {FG};z-index:0') if cur > 1 else ''
    return div('position:relative;display:flex;width:100%;max-width:880px;margin:0 auto', base, prog, cols)


def step_card(title, sub, body, back=None, nxt=None, label='Continue', note=''):
    head = div('', el('h1', 'margin:0;font-size:26px;line-height:1.2;font-weight:600;letter-spacing:-.03em', title),
               div(f'margin-top:8px;color:{MUT};font-size:14px;max-width:62ch', sub))
    nav = div(f'display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-top:28px;padding-top:20px;border-top:1px solid {LINE}',
              btn('Back', 'ghost', href=back) if back else '',
              div('margin-left:auto;display:flex;align-items:center;gap:14px;flex-wrap:wrap', span(f'font-size:12px;color:{DIM}', note) if note else '',
                  btn(label, 'pri', rt='arrow', href=nxt) if nxt else ''))
    return div(f'flex:1 1 600px;min-width:0;background:{SURF};border:1px solid {LINE};border-radius:14px;padding:32px;box-sizing:border-box',
               head, div('margin-top:24px;display:flex;flex-direction:column;gap:20px', *body), nav)


def aside(*cards):
    return div('flex:0 0 300px;min-width:0;display:flex;flex-direction:column;gap:14px', *cards)


def aside_card(title, rows, ic=None):
    items = ''.join(div('', div('font-size:13px;font-weight:600', h) if h else '', div(f'font-size:13px;color:{MUT};margin-top:2px;line-height:1.5', t)) for h, t in rows)
    head = div(f'display:flex;align-items:center;gap:8px;font:500 11px {MONO};letter-spacing:.1em;text-transform:uppercase;color:{DIM}', icon(ic, 14, DIM) if ic else '', title)
    return div(f'border:1px solid {LINE};border-radius:12px;padding:16px 18px;background:rgba(10,10,10,.7);display:flex;flex-direction:column;gap:12px', head, items)


def fld(label, value, hint='', mono_=False, typ='text', tail=None):
    fam = MONO if mono_ else SANS
    inp = el('input', f'width:100%;height:40px;box-sizing:border-box;background:{BG};border:1px solid {LINE2};border-radius:8px;padding:0 12px;color:{FG};font:400 14px {fam};outline:0',
             '', type=typ, value=value, readonly='readonly', aria_label=label)
    box = div('position:relative;display:flex;align-items:center', inp, div('position:absolute;right:10px;display:flex', tail)) if tail else inp
    return el('label', 'display:flex;flex-direction:column;gap:6px;min-width:0', [span('font-size:13px;font-weight:500', label), box,
                                                                                   span(f'font-size:12px;color:{DIM}', hint) if hint else ''])


def urlchip(t):
    return span(f'display:inline-flex;align-items:center;gap:10px;min-height:30px;padding:4px 10px;border-radius:6px;background:{BG};border:1px solid {LINE2};'
                f'font:400 12.5px {MONO};color:{FG};overflow-wrap:anywhere;-webkit-user-select:all;user-select:all', t, span(f'color:{DIM}', icon('copy', 13)))


def dim(s):
    return f'<span style="color:{DIM}">{s}</span>'


def fgc(s):
    return f'<span style="color:{FG}">{s}</span>'


# ---------------------------------------------------------------- install: the terminal and the tunnel
def diagram_setup():
    def box(side, ic, title, sub):
        return div(f'position:absolute;{side}:0;top:20px;width:280px;height:84px;box-sizing:border-box;padding:12px 16px;display:flex;align-items:center;gap:12px;'
                   f'background:{SURF2};border:1px solid {LINE3};border-radius:12px', icon(ic, 20, FG),
                   div('line-height:1.35', div('font-size:14px;font-weight:600', title), div(f'font:400 12px {MONO};color:{DIM}', sub)))
    a = box('left', 'term', 'Your computer', f'browser at localhost:{PORT}')
    b = box('right', 'server', 'This server', f'setup on 127.0.0.1:{PORT} only')
    line = div(f'position:absolute;left:292px;right:292px;top:61px;border-top:2px solid {FG}')
    d1 = span(f'position:absolute;left:286px;top:55px;width:12px;height:12px;border-radius:50%;background:{FG}')
    d2 = span(f'position:absolute;right:286px;top:55px;width:12px;height:12px;border-radius:50%;background:{FG}')
    lab = div(f'position:absolute;left:292px;right:292px;top:30px;text-align:center;font-size:12px;color:{MUT}', 'SSH tunnel: the connection you already use')
    lab2 = div(f'position:absolute;left:292px;right:292px;top:72px;text-align:center;font:400 11px {MONO};color:{DIM}', 'encrypted and checked against the host key')
    net = div(f'position:absolute;left:0;right:0;top:132px;height:46px;box-sizing:border-box;border:1px dashed {LINE3};border-radius:10px;display:flex;align-items:center;'
              f'justify-content:center;gap:10px;font-size:13px;color:{MUT}', icon('x', 14, DIM), 'The network and the internet: nothing listens. There is no open port to find or scan.')
    return div('position:relative;height:196px;min-width:760px', a, b, line, d1, d2, lab, lab2, net)


def install():
    chk = icon('check', 12, GREEN, 2.6, 'vertical-align:-2px;')

    def step(n, name, detail):
        return f'{dim(f"[{n}/6]")} {chk} {fgc(name.ljust(26))}{dim(detail)}'
    srv = [dim('you@server:~$') + ' ' + fgc('curl -fsSL https://install.example.com/get.sh -o get.sh'),
           dim('you@server:~$') + ' ' + fgc('less get.sh') + dim('      # read it first, if you like'),
           dim('you@server:~$') + ' ' + fgc('sudo bash get.sh'), ' ',
           step(1, 'Checking this host', 'Debian GNU/Linux 13, x86_64, systemd 257'),
           step(2, 'Checking the clock', 'in sync'),
           step(3, 'Downloading v0.1.0', 'checksums and signature match'),
           step(4, 'Installing the software', 'nothing is started yet'),
           step(5, 'Checking ports', '8443 and 9443 are free'),
           step(6, 'Starting setup', f'on this machine only, 127.0.0.1:{PORT}'), ' ',
           fgc('<b>Setup is ready.</b>') + ' Finish it now. If you have to leave, stop this machine.', ' ',
           '  1  On your own computer, run:', '       ' + fgc(TUNNEL),
           '  2  Then open this link:', '       ' + fgc(LINK), ' ',
           dim("  On this machine's own screen? Open the link there. No tunnel needed.")]
    pc = [dim('you@laptop:~$') + ' ' + fgc(TUNNEL),
          dim('Linux server 6.12.48-amd64 #1 SMP Debian'),
          dim('Last login: Fri Dec 18 14:02:11 2026 from 10.0.0.9'),
          dim('you@server:~$') + ' ' + dim('# leave this window open while you set up')]
    head = page_head('Install on the server, open one link',
                     'One command on the server prints everything you need next. The tunnel is the SSH connection you already use, so setup is never on the network.',
                     [btn('Next: the setup wizard', 'pri', rt='arrow', href='Setup1.dc.html')], over='First run')
    left = card(term(srv, 'you@server: ~'), 'On the server', 'Download it, read it, run it. It installs software only.', 'term', flex='3 1 600px')
    bar = div(f'display:flex;align-items:center;gap:10px;min-height:40px;padding:6px 16px;border:1px solid {LINE2};border-radius:999px;background:{SURF};font:400 13px {MONO};overflow-wrap:anywhere',
              icon('link', 14, DIM), LINK)
    right = card(div('display:flex;flex-direction:column;gap:16px', term(pc, 'you@laptop: ~'),
                     div('', div(f'font-size:13px;color:{MUT};margin-bottom:8px', 'Then, in your browser:'), bar,
                         div(f'font-size:12px;color:{DIM};margin-top:8px', 'No certificate and no warning: browsers show none for localhost.'))),
                  'On your computer', 'Paste the line the installer printed.', 'link', flex='2 1 480px')
    row = div('display:flex;flex-wrap:wrap;gap:16px;align-items:flex-start', left, right)
    net = card(div('overflow-x:auto', diagram_setup()), 'What is reachable while setup runs', 'Only the tunnel you opened', 'shield')
    body = column(head, row, net, gap=24, maxw=1240)
    return page(site_header('Install'), body, site_footer('The installer changes nothing on the network. If you have to leave, stop the machine.'), 300)


# ---------------------------------------------------------------- setup 1 to 6
def setup_page(cur, main, side, timer='14:52'):
    chips = [chip_box(icon('link', 13, DIM), f'localhost:{PORT}', span(f'color:{DIM}', 'through your SSH tunnel'), c=FG)]
    body = column(stepper(cur), div('display:flex;flex-wrap:wrap;gap:20px;align-items:flex-start', main, side))
    return page(site_header('Setup', chips), body, site_footer(FOOT_SETUP))


def need_row(ic, c, t, s, tag):
    return div(f'display:flex;align-items:flex-start;gap:14px;padding:14px 16px;border-top:1px solid {LINE}',
               div(f'width:30px;height:30px;border-radius:8px;border:1px solid {LINE2};background:{SURF2};color:{c};display:flex;align-items:center;justify-content:center;flex:none', icon(ic, 16)),
               div('flex:1;min-width:0', div('font-size:13px;font-weight:500', t), div(f'font-size:13px;color:{MUT};margin-top:2px', s)), tag)


def setup1():
    needs = div(f'border:1px solid {LINE};border-radius:12px;overflow:hidden',
                div(f'padding:12px 16px;font-size:13px;font-weight:600;background:{SURF2}', 'What you will need'),
                need_row('check', GREEN, 'This browser', 'You are already using it.', pill('Ready', 'ok')),
                need_row('key', FG, 'A security key', 'A FIDO2 key, such as a YubiKey 5. It approves every deploy with a touch. Setup works without one, but you cannot deploy until you have one.', pill('Needed to deploy', 'warn')),
                need_row('term', FG, 'A terminal on your own computer', 'For the sw tool that signs. You install it right after setup.', pill('After setup', 'mute')))
    main = step_card('Name your organisation', 'The first of five short steps, then one test sign in. It takes about three minutes.',
                     [fld('Organisation name', 'example-org', 'Shown at the top of every page. You can change it later.'), needs], nxt='Setup2.dc.html')
    side = aside(aside_card('This page', [('Only on this machine', 'You reached it through your SSH tunnel. It is not on the network, so nobody else can see it.'),
                                          ('You finish it', 'Setup runs until you press Finish. If you have to leave, stop the machine and run the installer again later.')], 'lock'))
    return setup_page(1, main, side, '14:52')


def layer(n, t, s, on=False):
    return div('display:flex;gap:12px', div(f'width:24px;height:24px;border-radius:50%;border:1px solid {FG if on else LINE3};display:flex;align-items:center;justify-content:center;font:500 12px {MONO};color:{FG if on else MUT};flex:none', str(n)),
               div('', div('font-size:13px;font-weight:600', t), div(f'font-size:13px;color:{MUT}', s)))


def setup2():
    strength = div('', gauge(80, FG, 6), div(f'margin-top:6px;font-size:12px;color:{DIM}', 'Strong. 16 characters and not on the list of common passwords.'))
    main = step_card('Create your login', 'This is the second layer. To get in, someone needs your certificate and this login.',
                     [fld('Username', 'admin-ops', 'Also the name on your certificate, so choose one you will recognise.', mono_=True),
                      div('display:flex;flex-direction:column;gap:10px', fld('Password', 'xxxxxxxxxxxxxxxx', typ='password'), strength),
                      fld('Confirm password', 'xxxxxxxxxxxxxxxx', typ='password')],
                     back='Setup1.dc.html', nxt='Setup3.dc.html')
    side = aside(div(f'border:1px solid {LINE};border-radius:12px;padding:16px 18px;background:rgba(10,10,10,.7);display:flex;flex-direction:column;gap:14px',
                     div(f'font:500 11px {MONO};letter-spacing:.1em;text-transform:uppercase;color:{DIM}', 'Two layers'),
                     layer(1, 'Your certificate', 'It belongs to your device. Without it the connection is refused and nothing is shown.', True),
                     layer(2, 'This login', 'It proves it is you. Stored as an argon2id hash, with a limit on tries.'),
                     div(f'padding-top:12px;border-top:1px solid {LINE};font-size:13px;color:{MUT}', 'One alone opens nothing.')))
    return setup_page(2, main, side, '14:41')


def check_row(t, s):
    return div(f'display:flex;align-items:center;gap:12px;padding:10px 16px;border-top:1px solid {LINE}', icon('check', 15, GREEN, 2.4),
               div('flex:1;min-width:0', span('font-size:13px;font-weight:500', t + ' '), span(f'font-size:13px;color:{MUT}', s)))


def setup3():
    free = pill('Free', 'ok')
    ports = div('display:flex;flex-wrap:wrap;gap:16px', div('flex:1 1 220px;min-width:0', fld('Port for people', '8443', mono_=True, tail=free)),
                div('flex:1 1 220px;min-width:0', fld('Port for servers', '9443', mono_=True, tail=free)))
    checks = div(f'border:1px solid {LINE};border-radius:12px;overflow:hidden',
                 div(f'padding:12px 16px;font-size:13px;font-weight:600;background:{SURF2}', 'Checked by the installer'),
                 check_row('Clock', 'in sync, so certificates will not fail on time'), check_row('Disk', '41 GB free'),
                 check_row('Containers', 'rootless Podman 5.4 with user namespaces'))
    fw = div(f'padding:14px 16px;border:1px solid {rgba(AMBER, .3)};border-radius:10px;background:{rgba(AMBER, .06)};display:flex;flex-direction:column;gap:10px',
             div('display:flex;gap:12px', span(f'color:{AMBER};margin-top:1px', icon('warn', 16)),
                 div('', div('font-size:13px;font-weight:600', 'A firewall is active (ufw)'),
                     div(f'font-size:13px;color:{MUT};margin-top:2px', 'The installer changed nothing. Allow both ports before the test in the last step:'))),
             div('padding-left:28px;display:flex;flex-direction:column;gap:8px', cmd('sudo ufw allow 8443/tcp'), cmd('sudo ufw allow 9443/tcp')))
    main = step_card('How will you reach Horizon?', 'The certificate is made for this address. Use the one you will type in your browser.',
                     [fld('Address of Horizon', ADDR, 'Prefilled with the address the installer saw. On a cloud server it may be a private one, so check it.', mono_=True),
                      ports, checks, fw], back='Setup2.dc.html', nxt='Setup4.dc.html')
    side = aside(aside_card('Why an address', [('A certificate names its place', 'Browsers refuse a certificate for a different address, so it has to be right.'),
                                                ('Fixed once setup is done', 'Your access package and the root your browser trusts are made for this address. A new address would mean new packages for everyone. A domain name you will keep is a better choice than a bare IP address.')], 'globe'),
                 aside_card('Two ports', [('People', 'Browsers connect here, with a certificate.'), ('Servers', 'Your servers connect out to this port. Horizon never connects to them.')], 'net'))
    return setup_page(3, main, side, '14:30')


def mbox(label):
    return div(f'padding:8px 10px;border:1px solid {LINE3};border-radius:8px;background:{SURF3};text-align:center;font-size:13px;font-weight:600;white-space:nowrap', label)


def connects_out():
    return icon('arrow', 16, MUT, 1.6, 'transform:scaleX(-1);')


def diag_one():
    return div(f'border:1px dashed {LINE3};border-radius:12px;padding:12px 14px;display:flex;flex-direction:column;gap:10px;align-items:center',
               span(f'font:500 10px {MONO};letter-spacing:.1em;color:{DIM}', 'ONE MACHINE'),
               div('display:flex;align-items:center;gap:10px', mbox('Horizon'), connects_out(), mbox('Your apps')),
               span(f'font:400 10px {MONO};color:{DIM}', 'the agent connects out'))


def diag_two():
    def srv(label, inner):
        return div(f'border:1px dashed {LINE3};border-radius:12px;padding:10px;display:flex;flex-direction:column;gap:8px;align-items:center',
                   span(f'font:500 10px {MONO};letter-spacing:.1em;color:{DIM};white-space:nowrap', label), inner)
    return div('display:flex;flex-direction:column;align-items:center;gap:10px',
               div('display:flex;align-items:center;gap:8px', srv('THIS SERVER', mbox('Horizon')), connects_out(), srv('OTHER SERVER', mbox('Your apps'))),
               span(f'font:400 10px {MONO};color:{DIM}', 'the agent connects out'))


def option_card(sel, title, tag, bullets, diagram):
    bd = f'1px solid {FG}' if sel else f'1px solid {LINE2}'
    sh = f'box-shadow:0 0 0 1px {FG};' if sel else ''
    radio = span(f'width:18px;height:18px;border-radius:50%;border:1.5px solid {FG if sel else LINE3};display:flex;align-items:center;justify-content:center;flex:none',
                 span(f'width:8px;height:8px;border-radius:50%;background:{FG}') if sel else '')
    head = div('display:flex;align-items:center;gap:10px', radio, div('min-width:0', div('font-size:15px;font-weight:600', title), div(f'font:400 11px {MONO};color:{DIM};margin-top:1px', tag)))
    bl = div('display:flex;flex-direction:column;gap:8px', *[div(f'display:flex;gap:8px;font-size:13px;color:{MUT}', icon('check', 14, FG if sel else DIM, 2.2, 'margin-top:3px;'), t) for t in bullets])
    return div(f'flex:1 1 280px;min-width:0;display:flex;flex-direction:column;gap:16px;padding:18px;border-radius:12px;background:{SURF2 if sel else SURF};border:{bd};{sh}box-sizing:border-box',
               head, diagram, bl)


def setup4():
    one = option_card(True, 'This machine', 'Try it out, small setups',
                      ['Horizon and your apps share this server.', 'They run as different system users, and the policy file belongs to root.', 'Add other servers whenever you like.'], diag_one())
    two = option_card(False, 'Another server', 'For production',
                      ['This machine only runs Horizon.', 'You run one command on your own computer to add the server.', 'The full security claim is made for this setup.'], diag_two())
    key = div(f'border:1px solid {LINE};border-radius:12px;padding:16px 18px;display:flex;flex-direction:column;gap:10px',
              div('display:flex;align-items:center;gap:8px', icon('key', 15), span('font-size:13px;font-weight:600', 'Your signing key'), span(f'margin-left:auto;font-size:12px;color:{DIM}', 'Optional now')),
              div(f'padding:12px;border:1px solid {LINE2};border-radius:8px;background:{BG};font:400 12.5px/1.6 {MONO};color:{MUT};overflow-wrap:anywhere',
                  'sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIEx3vQ admin-ops'),
              div(f'font-size:12px;color:{DIM}', 'The public part of your security key. This machine writes it into its own policy file, which only root can change. No key yet? Skip this and add it later, as root on this machine.'))
    note = callout('shield', 'Single machine mode, said plainly',
                   'If Horizon were taken over, an attacker would still have to break out through this machine\'s operating system to reach your apps. On another server they would get nothing there. Horizon shows this note on every page.')
    main = step_card('Where will your apps run?', 'You can add more servers later, whichever you pick.',
                     [div('display:flex;flex-wrap:wrap;gap:16px;align-items:stretch', one, two), key, note], back='Setup3.dc.html', nxt='Setup5.dc.html')
    side = aside(aside_card('Which one?', [('This machine', 'The quickest way to see it work. Good for trying it out and for small setups.'),
                                           ('Another server', 'What we suggest once you rely on it. Horizon then holds nothing that could reach your apps.')], 'server'))
    return setup_page(4, main, side, '14:22')


def ticket():
    star_bg = (f'<svg viewBox="-60 -60 120 120" width="160" height="160" aria-hidden="true" style="position:absolute;right:-34px;top:-34px;opacity:.1">'
               f'<path d="{star_path(0, 0, 56)}" fill="{FG}"/></svg>')

    def fact(k, v):
        return div('', div(f'font:500 10px {MONO};letter-spacing:.1em;color:{DIM}', k), div(f'font:400 13px {MONO};color:{FG};margin-top:2px', v))
    left = div(f'position:relative;overflow:hidden;flex:1 1 300px;min-width:0;padding:24px 26px;display:flex;flex-direction:column;gap:16px;background-image:radial-gradient(#262626 1px,transparent 1px);background-size:14px 14px',
               star_bg, div('display:flex;align-items:center;gap:10px', logo(20), span(f'font:600 12px {MONO};letter-spacing:.3em', 'ACCESS PASS')),
               div('', div('font-size:28px;font-weight:600;letter-spacing:-.03em;line-height:1.1', 'admin-ops'), div(f'font-size:13px;color:{MUT};margin-top:4px', 'example-org · Admin')),
               div('display:flex;flex-wrap:wrap;gap:12px 28px;margin-top:auto', fact('VALID FOR', '365 days'), fact('SERIAL', '5c1e…9a02'), fact('ISSUER', 'example-org access CA')))
    right = div(f'flex:0 0 310px;box-sizing:border-box;padding:24px 22px;display:flex;flex-direction:column;gap:14px;border-left:2px dashed {LINE3};background:{SURF2}',
                div('display:flex;align-items:flex-start;gap:10px', span(f'color:{MUT};margin-top:2px', icon('file', 18)),
                    div('min-width:0', div(f'font:500 12px {MONO};overflow-wrap:anywhere', 'starwalk-access-admin-ops.p12'), div(f'font-size:12px;color:{DIM}', '3.4 KB · certificate, key, access CA root'))),
                btn('Download package', 'pri', 'download', x='width:100%;'),
                div('', div(f'font-size:12px;color:{DIM};margin-bottom:6px', 'Passphrase, shown once'),
                    div(f'display:flex;align-items:center;gap:10px;min-height:38px;padding:8px 12px;border:1px solid {LINE3};border-radius:8px;background:{BG};font:500 13px {MONO};line-height:1.45;overflow-wrap:anywhere',
                        'maple-orbit-cedar-ember-quartz', span(f'margin-left:auto;color:{DIM}', icon('copy', 14)))))
    notch = lambda pos: span(f'position:absolute;left:calc(100% - 310px - 11px);{pos}:-11px;width:22px;height:22px;border-radius:50%;background:{SURF};border:1px solid {LINE3};box-sizing:border-box')
    return div(f'position:relative;overflow:hidden;display:flex;flex-wrap:nowrap;border:1px solid {LINE3};border-radius:14px;background:{SURF2}', left, right, notch('top'), notch('bottom'))


def os_col(name, steps):
    return div(f'flex:1 1 170px;min-width:0;border:1px solid {LINE};border-radius:12px;padding:14px 16px',
               div('font-size:13px;font-weight:600;margin-bottom:6px', name),
               *[div(f'display:flex;gap:10px;font-size:13px;color:{MUT};margin-top:8px', span(f'font:500 11px {MONO};color:{DIM};flex:0 0 12px;padding-top:2px', str(i)), s) for i, s in enumerate(steps, 1)])


def setup5():
    imp = div('display:flex;flex-wrap:wrap;gap:12px',
              os_col('macOS', ['Double click the file.', 'Enter the passphrase. Keychain Access opens.', 'Open the access CA root and set it to Always Trust.']),
              os_col('Windows', ['Double click the file.', 'Choose Current User and enter the passphrase.', 'Put the root in Trusted Root Certification Authorities.']),
              os_col('Linux and Firefox', ['Open Settings, then Privacy and Security, then View Certificates.', 'Import the file under Your Certificates and the root under Authorities.', 'Restart the browser.']))
    main = step_card('Get your access package', 'A certificate, its key and the root that lets your browser trust Horizon, in one file.',
                     [ticket(), div('', div('font-size:13px;font-weight:600;margin-bottom:10px', 'Import it'), imp)],
                     back='Setup4.dc.html', nxt='Setup6.dc.html', label='I have imported it', note='The test comes next')
    side = aside(aside_card('What is in the file', [('Your certificate', 'Public. It names you and your device.'), ('Its private key', 'Made on this server, kept in memory and wiped once you have downloaded it. If the download fails, go back and make a new one.'),
                                                  ('The access CA root', 'Public. It lets your browser trust Horizon.')], 'file'),
                 aside_card('Keep the passphrase', [(None, 'Without it the file cannot be opened. It is shown once and never stored.')], 'lock'))
    return setup_page(5, main, side, '14:12')


def radar(size=88):
    rings = ''.join(span(f'position:absolute;left:0;top:0;right:0;bottom:0;border-radius:50%;border:1px solid {LINE3};animation:ping 2.6s ease-out infinite;animation-delay:{d}s') for d in (0, .9, 1.8))
    core = span(f'position:absolute;left:{size * .3:.0f}px;top:{size * .3:.0f}px;right:{size * .3:.0f}px;bottom:{size * .3:.0f}px;border-radius:50%;border:1px solid {LINE2};background:{BG}')
    star = star_mark('done', 26)
    return div(f'position:relative;width:{size}px;height:{size}px;flex:none;display:flex;align-items:center;justify-content:center', rings, core, span('position:relative;display:flex', star))


def num_row(n, text, extra=''):
    return div('display:flex;align-items:flex-start;gap:12px', span(f'width:22px;height:22px;border-radius:50%;border:1px solid {LINE3};display:flex;align-items:center;justify-content:center;font:500 11px {MONO};color:{MUT};flex:none', str(n)),
               div('display:flex;flex-direction:column;gap:8px;padding-top:1px', span('font-size:14px', text), extra))


def setup6():
    steps = div('display:flex;flex-direction:column;gap:16px', num_row(1, 'Open Horizon in this browser.', urlchip(SITE)),
                num_row(2, 'Choose the certificate admin-ops when the browser asks for one.'), num_row(3, 'Sign in with your username and password.', btn('See the sign in page', 'ghost', rt='arrow', href='SignIn.dc.html')))
    status = div(f'display:flex;align-items:center;gap:20px;flex-wrap:wrap;padding:18px 20px;border:1px solid {LINE2};border-radius:12px;background:{SURF2}', radar(),
                 div('flex:1 1 260px;min-width:0', div('font-size:16px;font-weight:600;letter-spacing:-.01em', 'Waiting for your first sign in'),
                     div(f'font-size:13px;color:{MUT};margin-top:2px', 'This page checks every few seconds and shows when a sign in has worked. You can finish at any time.'),
                     div(f'margin-top:8px;font:400 12px {MONO};color:{DIM}', 'Last check 14:36:12 · no sign in yet')))

    def tr(q, a):
        return div(f'padding:12px 16px;border-top:1px solid {LINE}', div('font-size:13px;font-weight:500', q), div(f'font-size:13px;color:{MUT};margin-top:2px', a))
    trouble = div(f'border:1px solid {LINE};border-radius:12px;overflow:hidden', div(f'padding:12px 16px;font-size:13px;font-weight:600;background:{SURF2}', 'If something is wrong'),
                  tr('The page does not load', 'Open ports 8443 and 9443 in your firewall or in your provider\'s panel.'),
                  tr('The browser offers no certificate', 'Import the package again, then restart the browser.'),
                  tr('The browser warns about the address', 'Import the access CA root, and check the address matches step 3.'))
    main = step_card('Test it, then finish', 'Sign in once on the real address to check the certificate works. If it does not, only root on this machine can make a new package.',
                     [steps, status, trouble], back='Setup5.dc.html', nxt='FirstRun.dc.html', label='Finish setup', note='Closes setup for good')
    side = aside(aside_card('When you finish', [('Setup closes for good', 'The setup program stops and cannot start again without root on this machine.'),
                                              ('Horizon keeps running', 'It answers only to certificates. No restart is needed.')], 'check'))
    return setup_page(6, main, side, '09:41')


# ---------------------------------------------------------------- first run home
NAV_FIRST = [
    ('Workspace', [('home', 'Home', 'Main', '', 'home'), ('inbox', 'Proposals', 'Proposals', '', 'proposals'), ('grid', 'Projects', 'Projects', '', 'projects')]),
    ('Infrastructure', [('server', 'Servers', 'Servers', '1', 'servers'), ('pulse', 'Monitor', 'Monitor', '', 'monitor')]),
    ('Trust', [('shield', 'StarWalk CA', 'CA', '', 'ca'), ('log', 'Audit log', 'Audit', '', 'audit'), ('key', 'Keys and access', 'Keys', '1', 'keys'), ('sliders', 'Node policy', 'Policy', 'v1', 'policy')]),
]
STATUS_FIRST = [(GREEN, 'mTLS', 'admin-ops · cert 365 d'), (FG, 'Mode', 'single machine'), (DIM, 'CA', 'not connected'), (GREEN, 'Policy', 'v1'), (GREEN, 'Agents', '1 of 1'), (GREEN, 'Clocks', 'within 1 s')]


def mode_banner():
    return div(f'display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding:10px 14px;border:1px solid {LINE2};border-radius:10px;background:{SURF}',
               span(f'color:{FG};display:flex', icon('shield', 16)), span('font-size:13px;font-weight:600', 'Single machine mode'),
               span(f'font-size:13px;color:{MUT};flex:1 1 360px', 'Horizon and your apps share this server. Fine for trying it out and for small setups. For production, use another server.'),
               btn('What this means', 'ghost', rt='arrow'))


def mini_chart():
    cx, cy = 180, 100
    node = (262, 54)
    out = ''
    for r in (52, 92):
        out += f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{LINE2}" stroke-dasharray="2 7"/>'
    for x, y in [(92, 56), (104, 150), (256, 150)]:
        out += f'<line x1="{x}" y1="{y}" x2="{cx}" y2="{cy}" stroke="{LINE}" stroke-dasharray="2 6"/><circle cx="{x}" cy="{y}" r="5" fill="{BG}" stroke="{LINE3}" stroke-dasharray="2 2"/>'
    out += (f'<line x1="{node[0]}" y1="{node[1]}" x2="{cx}" y2="{cy}" stroke="{LINE2}"/>'
            f'<line x1="{node[0]}" y1="{node[1]}" x2="{cx}" y2="{cy}" stroke="{MUT}" stroke-dasharray="3 9" style="animation:flow 2.4s linear infinite"/>'
            f'<circle cx="{node[0]}" cy="{node[1]}" r="11" fill="#fff" fill-opacity=".06"/><circle cx="{node[0]}" cy="{node[1]}" r="4.2" fill="{FG}"/>'
            f'<circle cx="{cx}" cy="{cy}" r="30" fill="#fff" fill-opacity=".05"/><path d="{star_path(cx, cy, 15)}" fill="{FG}"/>')
    svg = (f'<svg viewBox="0 0 360 200" width="360" height="200" role="img" aria-label="Star chart: the platform and one server, this-machine" '
           f'style="display:block;width:100%;height:auto">{out}</svg>')

    def lab(x, y, name, sub, mode='right'):
        tr = {'right': 'translate(12px,-50%)', 'center': 'translate(-50%,0)', 'left': 'translate(calc(-100% - 12px),-50%)'}[mode]
        ta = {'right': 'left', 'center': 'center', 'left': 'right'}[mode]
        return div(f'position:absolute;left:{x / 3.6:.3f}%;top:{y / 2.0:.3f}%;transform:{tr};white-space:nowrap;line-height:1.25;text-align:{ta}',
                   div('font-size:13px;font-weight:500', name), div(f'font:400 11px {MONO};color:{DIM}', sub))
    return div('position:relative;width:100%;max-width:400px;margin:0 auto', svg, lab(node[0], node[1], 'this-machine', ADDR), lab(cx, cy + 22, 'Platform', 'no authority', 'center'))


def first_run():
    head = page_head('Welcome, admin-ops', 'Setup finished and closed, and it cannot start again. Three steps to your first deploy.',
                     [btn('Add a server', 'sec', 'plus', href='AddServer.dc.html'), btn('Propose the sample app', 'pri', 'edit', href='Proposals.dc.html')],
                     over='Friday 18 December · 14:38 UTC')
    steps = rail([('done', 'Horizon installed', 'You finished setup, so it closed for good', '14:37'),
                  ('now', 'Install sw on your computer', 'The tool that signs your deploys, in your terminal', 'now'),
                  ('todo', 'Register your security key', 'So this server knows who may approve changes', ''),
                  ('todo', 'Deploy the sample app', 'Propose it here, then approve it with a touch in your terminal', '')], 16)
    dl = div(f'display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-top:20px;padding-top:16px;border-top:1px solid {LINE}',
             btn('sw for macOS', 'sec', 'download'), btn('sw for Linux', 'sec', 'download'),
             span(f'font-size:12px;color:{DIM};margin-left:6px', 'It signs with OpenSSH. On a Mac, install OpenSSH from Homebrew first.'))
    first = card(div('', steps, dl), 'Your first deploy', 'Three steps, about five minutes', 'play', right=pill('1 of 4 done', 'mute'), flex='3 1 520px')

    def srow(name, sub, p):
        return div(f'display:flex;align-items:center;gap:12px;padding:12px 0;border-top:1px solid {LINE}', icon('server', 16, DIM),
                   div('flex:1;min-width:0', div('font-size:13px;font-weight:500', name), div(f'font:400 12px {MONO};color:{DIM}', sub)), p)
    servers = card(div('', mini_chart(), div('margin-top:8px', srow('this-machine', f'{ADDR} · rootless Podman 5.4', pill('Reporting', 'ok')))),
                   'Your servers', 'This machine is the first star', 'server', right=btn('Add a server', 'ghost', rt='arrow', href='AddServer.dc.html'), flex='2 1 380px')
    row = div('display:flex;flex-wrap:wrap;gap:16px;align-items:stretch', first, servers)

    def know(ic, t, s):
        return card(div('', div(f'font-size:13px;color:{MUT}', s)), t, None, ic, flex='1 1 260px')
    info = div('display:flex;flex-wrap:wrap;gap:16px', know('term', 'Approvals happen in your terminal', 'This page can propose. Signing needs your key and a touch, in the terminal.'),
               know('lock', 'Only your certificate gets in', 'Anyone without it sees nothing. Even with it, they still need a login.'),
               know('shield', 'The CA is a feature, not a requirement', 'Connect StarWalk CA when you want certificates for your apps. Nothing above needs it.'))
    return shell('home', [crumb('example-org'), crumb('Home', False)], [mode_banner(), head, row, info], deco=dotgrid(), nav=NAV_FIRST,
                 who=('AO', 'admin-ops', 'example-org · cert 365 d'), status=STATUS_FIRST)


# ---------------------------------------------------------------- sign in (the front door, behind the certificate)
def login_card(title, sub, cert, fields, button, foot):
    return div(f'flex:1 1 auto;min-width:0;background:{SURF};border:1px solid {LINE};border-radius:14px;padding:32px;display:flex;flex-direction:column;gap:18px;box-sizing:border-box',
               div('display:flex;align-items:center;gap:10px', logo(22), span(f'font:600 13px {MONO};letter-spacing:.3em', 'EXAMPLE-ORG')),
               div('', el('h1', 'margin:0;font-size:24px;line-height:1.2;font-weight:600;letter-spacing:-.03em', title), div(f'margin-top:6px;color:{MUT};font-size:14px', sub)),
               cert, *fields, button, div(f'font-size:12px;color:{DIM};line-height:1.5', foot))


def cert_row(sub):
    return div(f'display:flex;align-items:center;gap:12px;padding:12px 14px;border:1px solid {rgba(GREEN, .3)};border-radius:10px;background:{rgba(GREEN, .06)}',
               span(f'color:{GREEN};display:flex', icon('shield', 18)),
               div('min-width:0;line-height:1.4', div('font-size:13px;font-weight:600', 'Certificate accepted'), div(f'font:400 12px {MONO};color:{MUT};overflow-wrap:anywhere', sub)))


def sign_in():
    chips = [chip_box(icon('lock', 13, DIM), SITE, c=FG), chip_box(icon('check', 13, GREEN, 2.4), 'Certificate accepted')]

    def cap(t):
        return div(f'font:500 11px {MONO};letter-spacing:.1em;color:{DIM};margin-bottom:10px', t)
    left = div('flex:1 1 420px;min-width:0;max-width:480px;display:flex;flex-direction:column', cap('EVERY DAY'),
               login_card('Sign in', 'Your certificate got you this far. Now prove it is you.', cert_row('admin-ops · example-org access CA · 363 days left'),
                          [fld('Username', 'admin-ops', 'From your certificate.', mono_=True), fld('Password', 'xxxxxxxxxxxxxxxx', typ='password')],
                          btn('Sign in', 'pri', href='Main.dc.html', x='width:100%;height:40px;'), 'Lost your certificate or your password? Ask an admin. There is no reset by email.'))
    right = div('flex:1 1 420px;min-width:0;max-width:480px;display:flex;flex-direction:column', cap('FIRST SIGN IN, NEW PERSON'),
                login_card('Activate your account', 'Your admin gave you a code. Use it once, then choose your own password.', cert_row('admin-kim · example-org access CA · 365 days left'),
                           [fld('Activation code', 'K7Q2-M9XP', 'Works once and expires 24 hours after it was made.', mono_=True), fld('Choose a password', 'xxxxxxxxxxxxxxxx', typ='password')],
                           btn('Activate and sign in', 'pri', href='Main.dc.html', x='width:100%;height:40px;'), 'Your admin never sees your password.'))

    def point(ic, t, s):
        return div('flex:1 1 280px;display:flex;gap:12px', span(f'color:{DIM};margin-top:2px;display:flex', icon(ic, 16)),
                   div('', div('font-size:13px;font-weight:600', t), div(f'font-size:13px;color:{MUT};margin-top:2px', s)))
    strip = div(f'display:flex;flex-wrap:wrap;gap:20px 32px;padding-top:28px;border-top:1px solid {LINE}',
                point('lock', 'No certificate, no page', 'A browser without one is refused before it sees anything, not even this form.'),
                point('key', 'A stolen certificate opens nothing', 'The login is still in the way, and it limits tries.'),
                point('shield', 'A stolen password opens nothing', 'The login cannot be reached without a certificate.'))
    body = column(div('display:flex;flex-wrap:wrap;gap:40px;justify-content:center;align-items:stretch', left, right), strip, maxw=1080)
    return page(site_header('Sign in', chips), body, site_footer('A session belongs to the certificate that opened it. Signing a change still needs your hardware key, in the terminal.'))


# ---------------------------------------------------------------- people and roles
def people():
    head = page_head('Keys and access', 'Who can reach Horizon, as what, and with which certificate. A certificate alone opens nothing: everyone also logs in.',
                     [btn('Add person', 'pri', 'plus', href='AddPerson.dc.html')], over='Trust')
    tb = tabs([('Signing keys', None, False, 'Keys.dc.html'), ('People and access', '6', True, None)])

    def cert(p, label, c=FG):
        return div('display:flex;align-items:center;gap:10px', ring(p, 28, 3, c, ''), span(f'font:400 12px {MONO};color:{AMBER if c == AMBER else MUT}', label))

    def login(t, ok=True):
        return span(f'display:inline-flex;align-items:center;gap:6px;color:{MUT}', icon('check', 14, GREEN, 2.4), t) if ok else t

    def who(av, name, you=False):
        return div('display:flex;align-items:center;gap:12px', avatar(av, 30), div('', div('font-weight:500', name + (' (you)' if you else ''))))
    manage = lambda: btn('Manage', 'sec', rt='chevr', href='ManagePerson.dc.html', x='height:28px;padding:0 10px;')
    rows = [[who('AO', 'admin-ops', True), chip('Admin'), cert(2, '6 d left, new package offered', AMBER), login('Password set'), span(f'color:{DIM}', 'now'), manage()],
            [who('AL', 'admin-lead'), chip('Admin'), cert(78, '286 d left'), login('Password set'), span(f'color:{DIM}', 'today 14:02'), manage()],
            [who('AD', 'admin-dev'), chip('Operator'), cert(3, '12 d left', AMBER), login('Password set'), span(f'color:{DIM}', 'today 13:40'), manage()],
            [who('VA', 'viewer-audit'), chip('Auditor'), cert(91, '331 d left'), login('Password set'), span(f'color:{DIM}', '2 days ago'), manage()],
            [who('AK', 'admin-kim'), chip('Viewer'), span(f'font:400 12px {MONO};color:{MUT}', 'Package made 10 min ago'), login(pill('Waiting for activation', 'warn'), False), span(f'color:{DIM}', 'never'), manage()],
            [who('AX', 'admin-old'), chip('Operator'), span(f'font:400 12px {MONO};color:{MUT}', 'On the denylist since 16 Dec'), login(pill('Revoked', 'bad'), False), span(f'color:{DIM}', '16 Dec'), span(f'color:{DIM}', 'None')]]
    tbl = card_flush(table(['Person', 'Role', 'Certificate', 'Login', 'Last sign in', 'Actions'], rows, [21, 10, 27, 19, 11, 12]), 'People', '6 people, 4 active', 'users', right=btn('Filter', 'sec', 'filter'))
    yes = lambda: icon('check', 15, FG, 2.2)
    no = lambda: icon('x', 13, LINE3)
    mat = card_flush(table(['What a role may do', 'Admin', 'Operator', 'Viewer', 'Auditor'], [
        [span('font-weight:500', 'See apps, servers and monitoring'), yes(), yes(), yes(), no()],
        [span('font-weight:500', 'Propose changes'), yes(), yes(), no(), no()],
        [span('font-weight:500', 'Read the audit log and reports'), yes(), yes(), yes(), yes()],
        [span('font-weight:500', 'Add and revoke people'), yes(), no(), no(), no()],
        [span('font-weight:500', 'Change Horizon settings'), yes(), no(), no(), no()]], [44, 14, 14, 14, 14]),
        'What each role may do', 'A role limits Horizon. What a person may sign is decided by each server\'s policy.', 'sliders', flex='3 1 540px')
    certs = card(div('', kv([('Issuer', 'example-org access CA'), ('Lifetime', '365 days, a new package is offered at 60 days left'), ('Revoked', '1, checked on every request'),
                             ('CA key', 'sealed to this host, used only by the issuer'), ('Trusted for', 'Horizon\'s address only')], 108),
                     div(f'margin-top:14px;padding:12px 14px;border:1px dashed {LINE3};border-radius:10px;font-size:13px;color:{MUT}', 'Custom roles with project scopes come later.')),
                 'Access certificates', 'Made by Horizon, for Horizon', 'shield', flex='2 1 320px')
    row = div('display:flex;flex-wrap:wrap;gap:16px;align-items:stretch', mat, certs)
    return shell('keys', [crumb('example-org'), crumb('Keys and access', False)], [head, tb, tbl, row])


def add_person():
    head = page_head('Add person', 'They get a package with a certificate and a one time activation code. You never see their password.',
                     [btn('Back to people', 'sec', href='People.dc.html')], over='Trust')
    chev = span(f'color:{DIM};display:flex', icon('chev', 15))
    form = card(div('display:flex;flex-direction:column;gap:16px',
                    fld('Name', 'admin-kim', 'Becomes the name on their certificate.', mono_=True),
                    fld('Role', 'Viewer', 'Sees apps, servers and monitoring, but cannot propose.', tail=chev),
                    fld('Projects', 'All projects', 'Project scopes come later.', tail=chev),
                    fld('Certificate lifetime', '365 days', 'A new package is offered when 60 days are left.'),
                    div(f'display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding-top:16px;border-top:1px solid {LINE}', pill('Package made 14:40', 'ok'),
                        span(f'font-size:12px;color:{DIM}', 'The activation code expires at 14:40 tomorrow.'))),
                'Person', None, 'users', flex='2 1 340px')

    def secret(label, value, sub):
        return div('', div(f'font-size:12px;color:{DIM};margin-bottom:6px', label),
                   div(f'display:flex;align-items:center;gap:10px;height:40px;padding:0 12px;border:1px solid {LINE3};border-radius:8px;background:{BG};font:500 15px {MONO}', value, span(f'margin-left:auto;color:{DIM}', icon('copy', 14))),
                   div(f'font-size:12px;color:{DIM};margin-top:6px', sub))
    pkg = card(div('display:flex;flex-direction:column;gap:18px',
                   div(f'display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding:12px 14px;border:1px solid {LINE2};border-radius:10px;background:{SURF2}', span(f'color:{MUT};display:flex', icon('file', 18)),
                       div('flex:1 1 220px;min-width:0', div(f'font:500 12.5px {MONO};overflow-wrap:anywhere', 'starwalk-access-admin-kim.p12'), div(f'font-size:12px;color:{DIM}', '3.4 KB · certificate, key, access CA root')),
                       btn('Download', 'sec', 'download')),
                   div('display:flex;flex-wrap:wrap;gap:16px', div('flex:1 1 100%;min-width:0', secret('Passphrase for the file, shown once', 'delta-ember-orbit-moss-quartz', 'Five words. Without them the file cannot be opened.')),
                       div('flex:1 1 240px;min-width:0', secret('Activation code, works once', 'K7Q2-M9XP', 'Expires 24 hours after it was made.'))),
                   callout('lock', 'Send them by two different routes', 'The file by email or chat, the passphrase and the code by a call or another app. Anyone who gets only one of them can do nothing.')),
                'Package for admin-kim', 'Made on Horizon. It is not stored after you leave this page.', 'download')
    steps = card(rail([('todo', 'Imports the package', 'Their browser now has a certificate', ''), ('todo', f'Opens {SITE}', 'The browser asks which certificate to use', ''),
                       ('todo', 'Enters the activation code', 'Works once', ''), ('todo', 'Chooses a password', 'You never see it', '')], 12),
                 'What admin-kim does next', 'Four steps, a few minutes', 'users')
    left = div('flex:2 1 340px;min-width:0;display:flex;flex-direction:column;gap:16px', form)
    right = div('flex:3 1 520px;min-width:0;display:flex;flex-direction:column;gap:16px', pkg, steps)
    row = div('display:flex;flex-wrap:wrap;gap:16px;align-items:flex-start', left, right)
    return shell('keys', [crumb('example-org'), crumb('Keys and access'), crumb('Add person', False)], [head, row])


# ---------------------------------------------------------------- manage a person
def radio_row(sel, title, sub):
    dot = span(f'width:16px;height:16px;border-radius:50%;border:1.5px solid {FG if sel else LINE3};display:flex;align-items:center;justify-content:center;flex:none;margin-top:2px',
               span(f'width:7px;height:7px;border-radius:50%;background:{FG}') if sel else '')
    return div(f'display:flex;gap:10px;padding:10px 12px;border:1px solid {FG if sel else LINE2};border-radius:10px;background:{SURF2 if sel else "transparent"}', dot,
               div('min-width:0', div('font-size:13px;font-weight:600', title), div(f'font-size:12.5px;color:{MUT};margin-top:2px;line-height:1.45', sub)))


def manage_person():
    head = page_head('admin-dev', 'Access to Horizon. A change here never changes what a server allows: signing keys are in each server\'s policy.',
                     [btn('Back to people', 'sec', href='People.dc.html')], over='Trust')
    summary = card(div('display:flex;flex-wrap:wrap;align-items:center;gap:20px 48px',
                       div('display:flex;align-items:center;gap:14px', avatar('AD', 44), div('', div('font-size:16px;font-weight:600', 'admin-dev'), div(f'font-size:12px;color:{DIM}', 'example-org'))),
                       div('flex:1 1 420px;min-width:0', kv([('Role', 'Operator'), ('State', pill('Active', 'ok')),
                                                             ('Certificate', span(f'font:400 12px {MONO};color:{AMBER}', '12 d left · serial a7d3…8f13')),
                                                             ('Password', 'Set'), ('Last sign in', 'today 13:40')], 110))))
    note = lambda t: div(f'font-size:13px;color:{MUT};line-height:1.5', t)
    c1 = card(div('display:flex;flex-direction:column;gap:12px',
                  note('Makes a new file and passphrase, shown once, as when a person is added. They import it and keep their password.'),
                  radio_row(False, 'The package was lost', 'The old certificate stops working now.'),
                  radio_row(True, 'The certificate is about to end', 'The old one keeps working until the new one is first used. Then it stops.'),
                  btn('Make a new package', 'pri', 'download', x='align-self:flex-start;margin-top:4px;')),
              'New package', 'For a lost package or a certificate that is ending', 'download', flex='1 1 320px')
    c2 = card(div('display:flex;flex-direction:column;gap:12px',
                  note('They choose a new password with a new activation code. Their certificate stays and keeps working. You never see the password.'),
                  kv([('Their sessions', 'end now'), ('Activation code', 'new, works once, 24 hours')], 128),
                  btn('Reset password', 'sec', 'lock', x='align-self:flex-start;margin-top:4px;')),
              'Reset password', 'For a forgotten password', 'lock', flex='1 1 320px')
    c3 = card(div('display:flex;flex-direction:column;gap:12px',
                  note('Ends their access to Horizon now. The certificate goes on the denylist and their sessions end. A person who comes back is added as a new person.'),
                  callout('warn', 'Their signing key stays in server policies', 'Servers keep trusting it until the owner removes it with a policy bundle. Revoking here does not reach any server.', 'warn'),
                  btn('Revoke access', 'sec', 'x', x=f'align-self:flex-start;margin-top:4px;color:{RED};border-color:{rgba(RED, .4)};')),
              'Revoke access', 'For someone who has left', 'x', flex='1 1 320px', x=f'border-color:{rgba(RED, .3)};')
    row = div('display:flex;flex-wrap:wrap;gap:16px;align-items:stretch', c1, c2, c3)
    eff = card_flush(table(['Action', 'The certificate', 'Sessions', 'Password'], [
        [span('font-weight:500', 'New package, lost'), 'The old one goes on the denylist now', 'End', 'Unchanged'],
        [span('font-weight:500', 'New package, ending'), 'The old one goes on the denylist when the new one is first used', 'Stay', 'Unchanged'],
        [span('font-weight:500', 'Reset password'), 'Unchanged', 'End', 'A new one, with a new code'],
        [span('font-weight:500', 'Revoke access'), 'On the denylist now', 'End', 'Gone with the person']], [22, 42, 12, 24]),
        'What each action does', 'Nothing here reaches a server', 'log')
    return shell('keys', [crumb('example-org'), crumb('Keys and access'), crumb('admin-dev', False)], [head, summary, row, eff])


# ---------------------------------------------------------------- add a server
def add_server():
    chk = icon('check', 12, GREEN, 2.6, 'vertical-align:-2px;')

    def step(n, name, detail):
        return f'{dim(f"[{n}/6]")} {chk} {fgc(name.ljust(26))}{dim(detail)}'
    lines = [dim('you@laptop:~$') + ' ' + fgc('sw node add you@10.0.0.33 --name app-3'), ' ',
             step(1, 'Connecting over SSH', '10.0.0.33'),
             '      ' + dim('Host key SHA256:3f9a41c21e7b05d4aa6e. Is this the server you mean?') + ' ' + fgc('yes'),
             step(2, 'Checking the server', 'Debian 13, rootless Podman 5.4, systemd 257'),
             step(3, 'Installing the agent', 'unprivileged, with its root helper'),
             step(4, 'Writing the first policy', 'your signing key is the only signer'),
             step(5, 'Enrolling', 'its certificate is installed'),
             step(6, 'Waiting for app-3', 'it connects out to Horizon'), ' ',
             fgc('<b>app-3 is enrolled.</b>') + ' It appears under Servers in a few seconds.']
    head = page_head('Add a server', 'Run one command on your own computer. Horizon never connects to the server, so there is nothing to open on it. The server connects out to Horizon.',
                     [btn('Back to servers', 'sec', href='Servers.dc.html')], over='Infrastructure')
    run = card(div('display:flex;flex-direction:column;gap:14px', cmd('sw node add you@10.0.0.33 --name app-3'), term(lines, 'you@laptop: ~')),
               'Run this on your own computer', 'It uses your own SSH login to the server, never one held by Horizon.', 'term', flex='3 1 600px')
    wait = card(div('display:flex;flex-direction:column;gap:16px',
                    div('display:flex;align-items:center;gap:18px', radar(76), div('', div('font-size:15px;font-weight:600', 'Waiting for app-3'), div(f'font-size:13px;color:{MUT};margin-top:2px', 'It will appear in Servers once it connects out.'))),
                    kv([('Server', 'app-3 · 10.0.0.33'), ('Connects to', f'{ADDR}:9443'), ('Status', 'Not seen yet')], 100)),
                'Enrolment', None, 'server', right=pill('Waiting', 'mute'), flex='2 1 320px')
    row = div('display:flex;flex-wrap:wrap;gap:16px;align-items:flex-start', run, wait)

    def know(ic, t, s):
        return card(div('', div(f'font-size:13px;color:{MUT}', s)), t, None, ic, flex='1 1 260px')
    info = div('display:flex;flex-wrap:wrap;gap:16px', know('shield', 'Host key first', 'The command shows the server\'s host key and waits for you to confirm it before it sends anything.'),
               know('key', 'The policy comes from you', 'The first policy lists your signing key. After that only root on the server can change it.'),
               know('lock', 'Nothing opens on the server', 'The agent connects out. The server needs no inbound port for it.'))
    return shell('servers', [crumb('example-org'), crumb('Servers'), crumb('Add a server', False)], [head, row, info])


PAGES = [
    ('Install', 'Install', install, 1000),
    ('Setup1', 'Setup 1 of 5: Organisation', setup1, 1000),
    ('Setup2', 'Setup 2 of 5: Login', setup2, 1000),
    ('Setup3', 'Setup 3 of 5: Address', setup3, 1100),
    ('Setup4', 'Setup 4 of 5: Where apps run', setup4, 1300),
    ('Setup5', 'Setup 5 of 5: Access package', setup5, 1200),
    ('Setup6', 'Setup: test and finish', setup6, 1100),
    ('FirstRun', 'First run home', first_run, 1100),
    ('SignIn', 'Sign in', sign_in, 1000),
    ('People', 'People and access', people, 1100),
    ('AddPerson', 'Add person', add_person, 1100),
    ('ManagePerson', 'Manage person', manage_person, 1100),
    ('AddServer', 'Add a server', add_server, 1100),
]
