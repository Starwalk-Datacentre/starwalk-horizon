"""StarWalk platform UI kit.

Tokens, icons and components that emit inline styled markup for the Design canvas
(.dc.html). Look: black ground, white actions, hairline borders, Geist type. Colour is
for state and data only. No JavaScript anywhere.
"""
import html
import math

# ---------------------------------------------------------------- tokens
BG = '#000000'
SURF = '#0a0a0a'
SURF2 = '#111111'
SURF3 = '#171717'
LINE = '#1f1f1f'
LINE2 = '#2e2e2e'
LINE3 = '#454545'
FG = '#ededed'
MUT = '#a1a1a1'
DIM = '#8f8f8f'
GREEN = '#3ecf8e'
AMBER = '#f5a524'
RED = '#f0616d'
BLUE = '#52a8ff'
PURPLE = '#bf7af0'
TEAL = '#2dd4bf'
PINK = '#ff6bab'
SANS = "'Geist','Inter',ui-sans-serif,system-ui,-apple-system,'Segoe UI',sans-serif"
MONO = "'Geist Mono',ui-monospace,'SF Mono',Menlo,Consolas,monospace"


def rgba(hexc, a):
    h = hexc.lstrip('#')
    return 'rgba(%d,%d,%d,%s)' % (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), a)


# ---------------------------------------------------------------- element helpers
def esc(s):
    return html.escape(str(s), quote=True)


def attrs(d):
    out = ''
    for k, v in d.items():
        if v is None:
            continue
        k = 'class' if k == 'cls' else k.replace('_', '-')
        out += ' %s="%s"' % (k, esc(v))
    return out


def flat(k):
    if k is None:
        return ''
    if isinstance(k, (list, tuple)):
        return ''.join(flat(x) for x in k)
    return str(k)


def el(tag, style='', kids='', **a):
    kids = flat(kids)
    st = ' style="%s"' % style if style else ''
    return '<%s%s%s>%s</%s>' % (tag, st, attrs(a), kids, tag)


def div(style='', *kids, **a):
    return el('div', style, kids, **a)


def span(style='', *kids, **a):
    return el('span', style, kids, **a)


def txt(s, size=14, color=FG, weight=400, mono=False, x=''):
    fam = MONO if mono else SANS
    return span('font:%d %dpx/1.45 %s;color:%s;%s' % (weight, size, fam, color, x), s)


# ---------------------------------------------------------------- icons (24 grid, stroked)
ICONS = {
    'home': '<path d="M3 11.5 12 4l9 7.5"/><path d="M5.5 10v9.5h13V10"/><path d="M10 19.5v-5h4v5"/>',
    'inbox': '<path d="M3.5 13.5 6 5h12l2.5 8.5V19h-17z"/><path d="M3.5 13.5H8l1 2.5h6l1-2.5h4.5"/>',
    'grid': '<rect x="4" y="4" width="6.5" height="6.5" rx="1.5"/><rect x="13.5" y="4" width="6.5" height="6.5" rx="1.5"/><rect x="4" y="13.5" width="6.5" height="6.5" rx="1.5"/><rect x="13.5" y="13.5" width="6.5" height="6.5" rx="1.5"/>',
    'server': '<rect x="4" y="4.5" width="16" height="6" rx="1.5"/><rect x="4" y="13.5" width="16" height="6" rx="1.5"/><path d="M7.5 7.5h.01M7.5 16.5h.01"/>',
    'db': '<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
    'globe': '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c2.5 2.6 3.7 5.6 3.7 9s-1.2 6.4-3.7 9"/><path d="M12 3C9.5 5.6 8.3 8.6 8.3 12s1.2 6.4 3.7 9"/>',
    'shield': '<path d="M12 3 20 6v6c0 4.5-3.2 7.8-8 9-4.8-1.2-8-4.5-8-9V6z"/><path d="m8.5 12 2.5 2.5 4.5-5"/>',
    'key': '<circle cx="8" cy="16" r="4"/><path d="m11 13 9.5-9.5"/><path d="m16 8 3 3"/><path d="m13.5 10.5 2 2"/>',
    'log': '<path d="M4 6h16M4 12h16M4 18h10"/>',
    'sliders': '<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>',
    'lock': '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
    'search': '<circle cx="11" cy="11" r="6"/><path d="m16 16 4 4"/>',
    'check': '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
    'x': '<path d="M6 6l12 12M18 6 6 18"/>',
    'warn': '<path d="M12 4 21 19H3z"/><path d="M12 10v4M12 16.8h.01"/>',
    'arrow': '<path d="M5 12h14M13 6l6 6-6 6"/>',
    'arrowur': '<path d="M7 17 17 7M9 7h8v8"/>',
    'plus': '<path d="M12 5v14M5 12h14"/>',
    'bell': '<path d="M6 16V11a6 6 0 1 1 12 0v5l1.5 2h-15z"/><path d="M10 20.5a2 2 0 0 0 4 0"/>',
    'pulse': '<path d="M3 12h4l2.5-6 4 12 2.5-6H21"/>',
    'cpu': '<rect x="7" y="7" width="10" height="10" rx="1.5"/><path d="M10 3v3M14 3v3M10 18v3M14 18v3M3 10h3M3 14h3M18 10h3M18 14h3"/>',
    'ram': '<rect x="3" y="8" width="18" height="8" rx="1.5"/><path d="M7 8v8M11 8v8M15 8v8M19 8v8"/>',
    'disk': '<rect x="3" y="12" width="18" height="7" rx="2"/><path d="m3 12 2.5-6h13L21 12M7 15.5h.01M11 15.5h4"/>',
    'net': '<circle cx="12" cy="5" r="2"/><circle cx="5" cy="19" r="2"/><circle cx="19" cy="19" r="2"/><path d="M12 7v5M12 12l-6 5M12 12l6 5"/>',
    'clock': '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
    'play': '<path d="M8 5v14l11-7z"/>',
    'refresh': '<path d="M20 11a8 8 0 1 0-2.3 6"/><path d="M20 5v6h-6"/>',
    'ext': '<path d="M14 4h6v6"/><path d="M20 4 11 13"/><path d="M18 14v5H5V6h5"/>',
    'filter': '<path d="M4 5h16l-6 8v6l-4-2v-4z"/>',
    'download': '<path d="M12 4v11"/><path d="m7 11 5 5 5-5"/><path d="M5 20h14"/>',
    'chev': '<path d="m6 9 6 6 6-6"/>',
    'chevr': '<path d="m9 6 6 6-6 6"/>',
    'updown': '<path d="m8 9 4-4 4 4M8 15l4 4 4-4"/>',
    'users': '<circle cx="9" cy="8" r="3"/><path d="M3 20a6 6 0 0 1 12 0"/><path d="M16 5.5a3 3 0 0 1 0 5.5"/><path d="M18 20a5 5 0 0 0-3-4.5"/>',
    'layers': '<path d="M12 4 3 9l9 5 9-5z"/><path d="m3 14 9 5 9-5"/>',
    'cube': '<path d="M12 3 20 7.5v9L12 21l-8-4.5v-9z"/><path d="M4.3 7.6 12 12l7.7-4.4M12 12v9"/>',
    'branch': '<circle cx="6" cy="6" r="2"/><circle cx="6" cy="18" r="2"/><circle cx="18" cy="8" r="2"/><path d="M6 8v8"/><path d="M18 10c0 4-6 3-10 7"/>',
    'term': '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M13 15h4"/>',
    'copy': '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/>',
    'eye': '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.8"/>',
    'more': '<path d="M12 5h.01M12 12h.01M12 19h.01" stroke-width="2.6"/>',
    'star': '<path d="M12 3l2.2 6.8L21 12l-6.8 2.2L12 21l-2.2-6.8L3 12l6.8-2.2z"/>',
    'panel': '<rect x="3" y="4" width="18" height="16" rx="2.5"/><path d="M9 4v16"/>',
    'file': '<path d="M7 3h7l4 4v14H7z"/><path d="M14 3v4h4M10 12h5M10 16h5"/>',
    'upload': '<path d="M12 20V9"/><path d="m7 13 5-5 5 5"/><path d="M5 4h14"/>',
    'trash': '<path d="M5 7h14M10 7V4h4v3M7 7l1 13h8l1-13"/>',
    'edit': '<path d="m4 20 4-1 11-11-3-3L5 16z"/><path d="m14 6 3 3"/>',
    'cal': '<rect x="4" y="5" width="16" height="15" rx="2"/><path d="M4 10h16M9 3v4M15 3v4"/>',
    'zap': '<path d="M13 3 5 14h6l-1 7 8-11h-6z"/>',
    'link': '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
    'hash': '<path d="M5 9h14M5 15h14M10 4 8 20M16 4l-2 16"/>',
    'dot': '<circle cx="12" cy="12" r="4" fill="currentColor" stroke="none"/>',
    'ring': '<circle cx="12" cy="12" r="6"/>',
    'dash': '<circle cx="12" cy="12" r="6" stroke-dasharray="3 3"/>',
    'undo': '<path d="M9 7 4 12l5 5"/><path d="M4 12h10a6 6 0 0 1 0 12"/>',
    'moon': '<path d="M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5z"/>',
    'help': '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.4-1 1-1 1.7M12 17h.01"/>',
}


def icon(n, s=16, c=None, sw=1.6, x=''):
    col = 'color:%s;' % c if c else ''
    return ('<svg viewBox="0 0 24 24" width="%d" height="%d" aria-hidden="true" '
            'style="flex:none;%s%sfill:none;stroke:currentColor;stroke-width:%s;stroke-linecap:round;stroke-linejoin:round">%s</svg>'
            % (s, s, col, x, sw, ICONS[n]))


def logo(size=22):
    """Seven by seven dot-matrix sparkle: the StarWalk mark."""
    cells = [(3, 0), (3, 1), (2, 2), (3, 2), (4, 2), (0, 3), (1, 3), (2, 3), (3, 3), (4, 3), (5, 3), (6, 3),
             (2, 4), (3, 4), (4, 4), (3, 5), (3, 6)]
    dots = ''.join('<circle cx="%s" cy="%s" r=".42"/>' % (x + .5, y + .5) for x, y in cells)
    return '<svg viewBox="0 0 7 7" width="%d" height="%d" aria-hidden="true" style="flex:none;fill:%s">%s</svg>' % (size, size, FG, dots)


# ---------------------------------------------------------------- small parts
TONE = {'ok': GREEN, 'warn': AMBER, 'bad': RED, 'info': BLUE, 'mute': MUT, 'white': FG}


def pill(text, tone='mute', dot=True, x=''):
    c = TONE[tone]
    neutral = tone in ('mute', 'white')
    bg = 'rgba(255,255,255,.05)' if neutral else rgba(c, .1)
    bd = LINE2 if neutral else rgba(c, .3)
    d = span('width:6px;height:6px;border-radius:50%%;background:%s;flex:none' % c) if dot else ''
    return span('display:inline-flex;align-items:center;gap:6px;height:22px;padding:0 9px;border-radius:999px;font-size:12px;'
                'font-weight:500;white-space:nowrap;color:%s;background:%s;border:1px solid %s;%s' % (c, bg, bd, x), d, text)


def chip(text, x=''):
    return span('display:inline-flex;align-items:center;gap:6px;height:22px;padding:0 8px;border-radius:6px;font:400 12px %s;'
                'color:%s;background:%s;border:1px solid %s;white-space:nowrap;%s' % (MONO, MUT, SURF2, LINE2, x), text)


def delta(text, tone='ok'):
    c = TONE[tone]
    return span('display:inline-flex;align-items:center;gap:4px;height:20px;padding:0 7px;border-radius:6px;font:500 12px %s;'
                'color:%s;background:%s;white-space:nowrap' % (MONO, c, rgba(c, .12)), text)


def kbd(text):
    return span('font:500 11px %s;border:1px solid %s;border-radius:4px;padding:1px 5px;color:%s;background:%s' % (MONO, LINE2, MUT, SURF), text)


def btn(text, kind='sec', ic=None, href=None, rt=None, x='', aria=None):
    base = ('display:inline-flex;align-items:center;justify-content:center;gap:8px;height:34px;padding:0 14px;border-radius:8px;'
            'font:500 13px %s;white-space:nowrap;cursor:pointer;text-decoration:none;box-sizing:border-box;' % SANS)
    if kind == 'pri':
        base += 'background:%s;color:#000;border:1px solid %s;' % (FG, FG)
        cls = 'bp'
    elif kind == 'sec':
        base += 'background:%s;color:%s;border:1px solid %s;' % (SURF, FG, LINE2)
        cls = 'bt'
    else:
        base += 'background:transparent;color:%s;border:1px solid transparent;' % MUT
        cls = 'bt'
    inner = (icon(ic, 15) if ic else '') + text + (icon(rt, 14) if rt else '')
    if href:
        return el('a', base + x, inner, href=href, cls=cls)
    return el('button', base + x, inner, type='button', cls=cls, aria_label=aria)


def ibtn(ic, label, x=''):
    return el('button', 'display:inline-flex;align-items:center;justify-content:center;width:34px;height:34px;border-radius:8px;'
              'background:%s;color:%s;border:1px solid %s;cursor:pointer;flex:none;%s' % (SURF, MUT, LINE2, x),
              icon(ic, 16), type='button', aria_label=label, cls='bt')


def avatar(init, size=24, x=''):
    return span('display:inline-flex;align-items:center;justify-content:center;width:%dpx;height:%dpx;border-radius:50%%;background:%s;'
                'border:1px solid %s;font:500 %dpx %s;color:%s;flex:none;box-sizing:border-box;%s' % (size, size, SURF3, LINE2, max(9, int(size * .4)), MONO, FG, x), init)


def avatars(inits, size=24, ring=SURF):
    out = ''
    for i, a in enumerate(inits):
        out += avatar(a, size, 'margin-left:%dpx;box-shadow:0 0 0 2px %s' % (-7 if i else 0, ring))
    return div('display:inline-flex;align-items:center', out)


def gauge(pct, color=None, h=12, label=None):
    if color is None:
        color = RED if pct >= 85 else AMBER if pct >= 70 else FG
    track = ('position:relative;height:%dpx;width:100%%;overflow:hidden;background:repeating-linear-gradient(90deg,%s 0 2px,transparent 2px 5px)' % (h, LINE2))
    fill = ('position:absolute;left:0;top:0;bottom:0;width:%s%%;background:repeating-linear-gradient(90deg,%s 0 2px,transparent 2px 5px);'
            'animation:fill 1.1s cubic-bezier(.2,.8,.2,1) both' % (pct, color))
    return div(track, div(fill), role='img', aria_label=label or ('%s percent' % pct))


def ring(pct, size=54, sw=3, color=FG, label='', lab=''):
    r = (size - sw) / 2.0
    c = 2 * math.pi * r
    off = c * (1 - pct / 100.0)
    svg = ('<svg viewBox="0 0 %d %d" width="%d" height="%d" aria-hidden="true" style="position:absolute;left:0;top:0;transform:rotate(-90deg)">'
           '<circle cx="%s" cy="%s" r="%s" fill="none" stroke="%s" stroke-width="%s"/>'
           '<circle cx="%s" cy="%s" r="%s" fill="none" stroke="%s" stroke-width="%s" stroke-linecap="round" stroke-dasharray="%.2f" stroke-dashoffset="%.2f"/></svg>'
           % (size, size, size, size, size / 2.0, size / 2.0, r, LINE2, sw, size / 2.0, size / 2.0, r, color, sw, c, off))
    return div('position:relative;width:%dpx;height:%dpx;display:inline-flex;align-items:center;justify-content:center;flex:none' % (size, size),
               svg, span('position:relative;font:500 %dpx %s;color:%s;%s' % (max(10, size // 4 + 1), MONO, color if color != LINE2 else FG, lab), label))


def kv(rows, label_w=130):
    out = ''
    for k, v in rows:
        out += div('display:flex;gap:16px;padding:9px 0;border-top:1px solid %s;font-size:13px' % LINE,
                   span('flex:0 0 %dpx;color:%s' % (label_w, DIM), k), span('min-width:0;color:%s;overflow-wrap:anywhere' % FG, v))
    return div('', out)


def mono(s, c=FG, size=12):
    return span('font:400 %dpx %s;color:%s' % (size, MONO, c), s)


def cmd(text, hint=''):
    return div('display:flex;align-items:center;gap:10px;flex-wrap:wrap',
               span('display:inline-flex;align-items:center;gap:10px;height:30px;padding:0 10px;border-radius:6px;background:%s;border:1px solid %s;font:400 12.5px %s;color:%s;-webkit-user-select:all;user-select:all'
                    % (BG, LINE2, MONO, FG), span('color:%s' % DIM, '$'), text, span('margin-left:6px;color:%s' % DIM, icon('copy', 13))),
               span('font:400 12px %s;color:%s' % (MONO, DIM), hint) if hint else '')


def field(label, value, mono_=False, hint='', ro=True, x=''):
    fam = MONO if mono_ else SANS
    inp = el('input', 'width:100%%;height:36px;box-sizing:border-box;background:%s;border:1px solid %s;border-radius:8px;padding:0 12px;color:%s;font:400 13px %s;outline:0'
             % (SURF, LINE2, FG, fam), '', type='text', value=value, readonly='readonly')
    lab = span('font-size:13px;font-weight:500;color:%s' % FG, label)
    h = span('font-size:12px;color:%s' % DIM, hint) if hint else ''
    return el('label', 'display:flex;flex-direction:column;gap:6px;min-width:0;%s' % x, [lab, inp, h])


def tabs(items):
    """items: [(label, count|None, active, href|None)]"""
    out = ''
    for label, count, active, href in items:
        c = span('margin-left:8px;font:500 11px %s;color:%s' % (MONO, FG if active else DIM), count) if count is not None else ''
        st = ('display:inline-flex;align-items:center;height:40px;padding:0 2px;margin-right:22px;font-size:14px;font-weight:%d;color:%s;'
              'border-bottom:2px solid %s;margin-bottom:-1px;text-decoration:none;white-space:nowrap' % (500 if active else 400, FG if active else MUT, FG if active else 'transparent'))
        out += el('a', st, [label, c], href=href or '#', cls='lk') if href else el('span', st, [label, c])
    return div('display:flex;flex-wrap:wrap;border-bottom:1px solid %s' % LINE, out)


def card(body, title=None, sub=None, ic=None, right='', pad='20px', x='', flex=None):
    head = ''
    if title or right:
        tile = div('width:30px;height:30px;border-radius:8px;background:%s;border:1px solid %s;display:flex;align-items:center;justify-content:center;color:%s;flex:none'
                   % (SURF2, LINE, MUT), icon(ic, 16)) if ic else ''
        t = div('min-width:0', div('font-size:14px;font-weight:600;letter-spacing:-.01em', title or ''),
                div('font-size:12px;color:%s;margin-top:1px' % DIM, sub) if sub else '')
        head = div('display:flex;align-items:center;gap:12px;margin-bottom:16px;flex-wrap:wrap', tile, t,
                   div('margin-left:auto;display:flex;align-items:center;gap:8px', right))
    fx = 'flex:%s;' % flex if flex else ''
    return div('background:%s;border:1px solid %s;border-radius:12px;padding:%s;min-width:0;box-sizing:border-box;%s%s' % (SURF, LINE, pad, fx, x), head, body)


def card_flush(body, title, sub=None, ic=None, right='', x='', flex=None):
    tile = div('width:30px;height:30px;border-radius:8px;background:%s;border:1px solid %s;display:flex;align-items:center;justify-content:center;color:%s;flex:none'
               % (SURF2, LINE, MUT), icon(ic, 16)) if ic else ''
    t = div('min-width:0', div('font-size:14px;font-weight:600;letter-spacing:-.01em', title),
            div('font-size:12px;color:%s;margin-top:1px' % DIM, sub) if sub else '')
    head = div('display:flex;align-items:center;gap:12px;padding:16px 20px;flex-wrap:wrap', tile, t, div('margin-left:auto;display:flex;align-items:center;gap:8px', right))
    fx = 'flex:%s;' % flex if flex else ''
    return div('background:%s;border:1px solid %s;border-radius:12px;min-width:0;overflow:hidden;box-sizing:border-box;%s%s' % (SURF, LINE, fx, x), head, body)


def table(cols, rows, widths, x='', pad='12px 16px'):
    """tables.md shape: one thead row, tbody rows, th scope, widths on the header row only."""
    hth = ''
    for c, w in zip(cols, widths):
        hth += ('<th scope="col" style="width:%s%%;text-align:left;font-weight:500;font-size:12px;color:%s;padding:10px 16px;background:%s;white-space:nowrap">%s</th>'
                % (w, DIM, SURF, c))
    body = ''
    for r in rows:
        cells = ''
        for i, c in enumerate(r):
            tag = 'th scope="row"' if i == 0 else 'td'
            close = 'th' if i == 0 else 'td'
            cells += ('<%s style="padding:%s;border-top:1px solid %s;font-size:13px;font-weight:%d;text-align:left;vertical-align:middle;color:%s">%s</%s>'
                      % (tag, pad, LINE, 500 if i == 0 else 400, FG, c if c else '<br>', close))
        body += '<tr class="rw">%s</tr>' % cells
    return div('overflow-x:auto', '<table class="t" style="width:100%%;%s"><thead><tr>%s</tr></thead><tbody>%s</tbody></table>' % (x, hth, body))


def page_head(title, sub, right='', over=None):
    o = div('font:500 12px %s;color:%s;letter-spacing:.08em;text-transform:uppercase;margin-bottom:8px' % (MONO, DIM), over) if over else ''
    return div('display:flex;flex-wrap:wrap;align-items:flex-end;justify-content:space-between;gap:16px',
               div('min-width:0;flex:1 1 420px', o,
                   el('h1', 'margin:0;font-size:30px;line-height:1.15;font-weight:600;letter-spacing:-.035em', title),
                   div('margin-top:8px;color:%s;font-size:14px;max-width:72ch' % MUT, sub)),
               div('display:flex;gap:8px;flex-wrap:wrap', right))


def term(lines, title='sw approve', x=''):
    """A terminal window. lines: list of html strings, one per line."""
    bar = div('display:flex;align-items:center;gap:7px;padding:10px 14px;border-bottom:1px solid %s;background:%s' % (LINE, SURF),
              span('width:10px;height:10px;border-radius:50%%;background:%s' % LINE2), span('width:10px;height:10px;border-radius:50%%;background:%s' % LINE2),
              span('width:10px;height:10px;border-radius:50%%;background:%s' % LINE2),
              span('margin-left:10px;font:400 12px %s;color:%s' % (MONO, DIM), title))
    body = div('padding:14px 16px;font:400 12.5px/1.75 %s;color:%s;overflow-x:auto' % (MONO, MUT), *[div('white-space:pre', l) for l in lines])
    return div('border:1px solid %s;border-radius:10px;background:%s;overflow:hidden;%s' % (LINE2, BG, x), bar, body)


def sparkline(vals, w=120, h=32, color=FG, fill=False):
    mn, mx = min(vals), max(vals)
    rng = (mx - mn) or 1
    pts = [(i * w / (len(vals) - 1.0), h - 3 - (v - mn) * (h - 6) / rng) for i, v in enumerate(vals)]
    d = smooth(pts)
    area = '<path d="%s L%s,%s L0,%s Z" fill="%s" stroke="none"/>' % (d, w, h, h, rgba(color, .12)) if fill else ''
    return ('<svg viewBox="0 0 %d %d" width="%d" height="%d" aria-hidden="true" style="display:block;max-width:100%%">%s'
            '<path d="%s" fill="none" stroke="%s" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>' % (w, h, w, h, area, d, color))


def smooth(pts):
    d = 'M%.1f,%.1f' % pts[0]
    n = len(pts)
    for i in range(n - 1):
        p0 = pts[i - 1] if i > 0 else pts[i]
        p1, p2 = pts[i], pts[i + 1]
        p3 = pts[i + 2] if i + 2 < n else p2
        c1 = (p1[0] + (p2[0] - p0[0]) / 6.0, p1[1] + (p2[1] - p0[1]) / 6.0)
        c2 = (p2[0] - (p3[0] - p1[0]) / 6.0, p2[1] - (p3[1] - p1[1]) / 6.0)
        d += ' C%.1f,%.1f %.1f,%.1f %.1f,%.1f' % (c1[0], c1[1], c2[0], c2[1], p2[0], p2[1])
    return d


# ---------------------------------------------------------------- constellation (the fleet as a star chart)
CORE = (320, 200)
CA_POS = (566, 66)
BUILD_POS = (78, 336)
FLEET = [  # name, x, y, state, address
    ('edge-1', 270, 150, 'ok', '10.0.0.21'),
    ('edge-2', 374, 246, 'off', '10.0.0.22'),
    ('web-1', 424, 140, 'ok', '10.0.0.11'),
    ('web-2', 202, 180, 'deploy', '10.0.0.12'),
    ('app-1', 299, 318, 'ok', '10.0.0.31'),
    ('app-2', 207, 241, 'warn', '10.0.0.32'),
    ('db-1', 488, 230, 'ok', '10.0.0.41'),
]


def star_path(cx, cy, r):
    k = r * .26
    return 'M%s,%s L%s,%s L%s,%s L%s,%s L%s,%s L%s,%s L%s,%s L%s,%s Z' % (
        cx, cy - r, cx + k, cy - k, cx + r, cy, cx + k, cy + k, cx, cy + r, cx - k, cy + k, cx - r, cy, cx - k, cy - k)


def constellation(uid='c', glow=True, h=None):
    cx, cy = CORE
    out = ''
    if glow:
        out += ('<defs><radialGradient id="%s-g" cx="50%%" cy="50%%" r="50%%"><stop offset="0" stop-color="#fff" stop-opacity=".09"/>'
                '<stop offset="1" stop-color="#fff" stop-opacity="0"/></radialGradient></defs>'
                '<circle cx="%d" cy="%d" r="190" fill="url(#%s-g)"/>' % (uid, cx, cy, uid))
    for r in (70, 120, 170):
        out += '<circle cx="%d" cy="%d" r="%d" fill="none" stroke="%s" stroke-dasharray="2 7"/>' % (cx, cy, r, LINE2)
    # sessions: node -> platform (the platform never connects out)
    for name, x, y, st, ad in FLEET:
        if st == 'off':
            out += '<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-dasharray="2 5"/>' % (x, y, cx, cy, LINE2)
        else:
            out += ('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s"/>'
                    '<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-dasharray="3 9" style="animation:flow 2.4s linear infinite"/>'
                    % (x, y, cx, cy, LINE2, x, y, cx, cy, MUT))
    out += ('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-dasharray="3 7" style="animation:flow 3s linear infinite"/>'
            % (CA_POS[0], CA_POS[1], cx, cy, MUT))
    out += ('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-dasharray="3 7" style="animation:flow 3s linear infinite"/>'
            % (BUILD_POS[0], BUILD_POS[1], 299, 318, LINE3))
    for name, x, y, st, ad in FLEET:
        if st == 'off':
            out += '<circle cx="%d" cy="%d" r="5.5" fill="%s" stroke="%s" stroke-width="1.2" stroke-dasharray="2 2"/>' % (x, y, BG, DIM)
        else:
            out += '<circle cx="%d" cy="%d" r="11" fill="#fff" fill-opacity=".06"/><circle cx="%d" cy="%d" r="4.2" fill="%s"/>' % (x, y, x, y, FG)
            if st == 'warn':
                out += '<circle cx="%d" cy="%d" r="9" fill="none" stroke="%s" stroke-width="1.2"/>' % (x, y, AMBER)
            if st == 'deploy':
                out += ('<circle cx="%d" cy="%d" r="9" fill="none" stroke="%s" stroke-width="1.2" stroke-dasharray="4 4" '
                        'style="transform-box:fill-box;transform-origin:center;animation:spin 5s linear infinite"/>' % (x, y, FG))
    out += '<circle cx="%d" cy="%d" r="30" fill="#fff" fill-opacity=".05"/><path d="%s" fill="%s"/>' % (cx, cy, star_path(cx, cy, 15), FG)
    out += '<path d="%s" fill="%s" stroke="%s" stroke-width="1.3"/>' % (star_path(CA_POS[0], CA_POS[1], 9), BG, FG)
    out += '<rect x="%d" y="%d" width="8" height="8" fill="%s" stroke="%s" stroke-width="1.2" transform="rotate(45 %d %d)"/>' % (BUILD_POS[0] - 4, BUILD_POS[1] - 4, BG, MUT, BUILD_POS[0], BUILD_POS[1])
    hh = ('%dpx' % h) if h else 'auto'
    return ('<svg viewBox="0 0 640 400" width="640" height="400" role="img" aria-label="Star chart of the fleet: six servers report to the platform, edge-2 is silent" '
            'style="display:block;width:100%%;height:%s">%s</svg>' % (hh, out))


def pct(v, total):
    return '%.4f%%' % (v * 100.0 / total)


def constellation_labels():
    out = ''

    def lab(x, y, name, sub, tone=FG, align='left'):
        left = pct(x, 640)
        top = pct(y, 400)
        tr = 'translate(12px,-50%)' if align == 'left' else 'translate(calc(-100% - 12px),-50%)'
        return div('position:absolute;left:%s;top:%s;transform:%s;white-space:nowrap;line-height:1.25' % (left, top, tr),
                   div('font-size:13px;font-weight:500;color:%s' % tone, name), div('font:400 11px %s;color:%s' % (MONO, DIM), sub))
    side = {'edge-1': 'right', 'web-2': 'right', 'app-2': 'right'}
    for name, x, y, st, ad in FLEET:
        sub = ad + (' · silent 14 min' if st == 'off' else ' · deploying' if st == 'deploy' else ' · memory 88%' if st == 'warn' else '')
        out += lab(x, y, name, sub, FG if st != 'off' else MUT, side.get(name, 'left'))
    out += lab(CORE[0], CORE[1] + 36, 'Platform', 'no authority', FG).replace('translate(12px,-50%)', 'translate(-50%,0)')
    out += lab(CA_POS[0], CA_POS[1] + 4, 'starwalk-ca', 'connects out only', FG, 'right')
    out += lab(BUILD_POS[0], BUILD_POS[1], 'build-1', 'never a run host', MUT)
    return out


# ---------------------------------------------------------------- shell
NAV = [
    ('Workspace', [('home', 'Home', 'Main', '', 'home'), ('inbox', 'Proposals', 'Proposals', '3', 'proposals'), ('grid', 'Projects', 'Projects', '3', 'projects')]),
    ('Infrastructure', [('server', 'Servers', 'Servers', '7', 'servers'), ('pulse', 'Monitor', 'Monitor', '', 'monitor')]),
    ('Trust', [('shield', 'StarWalk CA', 'CA', '38', 'ca'), ('log', 'Audit log', 'Audit', '', 'audit'),
               ('key', 'Keys and access', 'Keys', '4', 'keys'), ('sliders', 'Node policy', 'Policy', 'v7', 'policy')]),
]


def nav_item(ic, label, file, count, key, active):
    on = key == active
    base = ('display:flex;align-items:center;gap:10px;height:34px;padding:0 10px;border-radius:8px;font-size:14px;font-weight:%d;text-decoration:none;' % (500 if on else 400))
    base += ('background:%s;color:%s;box-shadow:inset 0 0 0 1px %s;' % (SURF2, FG, LINE)) if on else 'color:%s;' % MUT
    cnt = ''
    if count:
        if key == 'proposals':
            cnt = span('margin-left:auto;min-width:18px;height:18px;padding:0 5px;border-radius:999px;background:%s;color:#000;font:600 11px %s;display:inline-flex;align-items:center;justify-content:center' % (FG, MONO), count)
        else:
            cnt = span('margin-left:auto;font:400 12px %s;color:%s' % (MONO, DIM), count)
    return el('a', base, [icon(ic, 16, FG if on else DIM), span('', label), cnt], href='%s.dc.html' % file, cls='nv', aria_current='page' if on else None)


def sidebar(active, nav=None, who=None):
    groups = ''
    for g, items in (nav or NAV):
        groups += div('padding:16px 10px 6px;font-size:12px;color:%s' % DIM, g)
        groups += div('display:flex;flex-direction:column;gap:2px', *[nav_item(a, b, c, d, e, active) for a, b, c, d, e in items])
    top = div('display:flex;align-items:center;gap:10px;padding:2px 8px 16px',
              logo(22), span('font:600 14px %s;letter-spacing:.3em;color:%s' % (MONO, FG), 'STARWALK'), span('margin-left:auto;color:%s' % DIM, icon('panel', 16)))
    search = div('display:flex;align-items:center;gap:8px;height:36px;padding:0 10px;background:%s;border:1px solid %s;border-radius:8px;color:%s' % (SURF, LINE, DIM),
                 icon('search', 15),
                 el('input', 'flex:1;min-width:0;background:transparent;border:0;outline:0;color:%s;font:400 13px %s' % (FG, SANS), '', type='search', placeholder='Search', aria_label='Search'),
                 kbd('⌘K'))
    wi, wn, ws = who or ('AO', 'admin-ops', 'example-org · cert 6 d')
    me = div('display:flex;align-items:center;gap:10px;padding:8px 10px;border:1px solid %s;border-radius:10px;background:%s' % (LINE, SURF),
             avatar(wi, 28), div('min-width:0;line-height:1.3', div('font-size:13px;font-weight:500', wn), div('font-size:12px;color:%s' % DIM, ws)),
             span('margin-left:auto;color:%s' % DIM, icon('updown', 15)))
    return el('aside', 'flex:0 0 248px;box-sizing:border-box;border-right:1px solid %s;padding:18px 12px 14px;display:flex;flex-direction:column;gap:2px;background:%s' % (LINE, BG),
              [top, search, groups, div('margin-top:auto;padding-top:20px', me)])


def crumb(text, sw=True):
    return span('display:inline-flex;align-items:center;gap:6px;font-size:14px;font-weight:500', text, icon('updown', 14, DIM) if sw else '')


def crumbs(items, right=''):
    out = []
    for i, it in enumerate(items):
        if i:
            out.append(span('color:%s;font-size:16px' % LINE3, '/'))
        out.append(it)
    bar = div('display:flex;align-items:center;gap:12px;flex-wrap:wrap;min-width:0', *out)
    tools = div('margin-left:auto;display:flex;align-items:center;gap:8px', right,
                ibtn('bell', 'Notifications', 'border-color:transparent;background:transparent'), ibtn('help', 'Help', 'border-color:transparent;background:transparent'))
    return el('header', 'display:flex;align-items:center;gap:16px;min-height:56px;box-sizing:border-box;padding:8px 28px;border-bottom:1px solid %s;flex-wrap:wrap' % LINE, [bar, tools])


def statusbar(items=None):
    def it(c, k, v):
        return span('display:inline-flex;align-items:center;gap:7px;white-space:nowrap', span('width:6px;height:6px;border-radius:50%%;background:%s' % c), span('color:%s' % DIM, k), span('color:%s' % FG, v))
    items = items or [(GREEN, 'mTLS', 'admin-ops · cert 6 d'), (GREEN, 'CA snapshot', '42 s'), (GREEN, 'Policy', 'v7'), (AMBER, 'Agents', '6 of 7'), (GREEN, 'Clocks', 'within 2 s')]
    left = div('display:flex;align-items:center;gap:22px;flex-wrap:wrap', *[it(c, kk, v) for c, kk, v in items])
    right = span('margin-left:auto;color:%s;white-space:nowrap' % DIM, 'View and propose here. Signing happens in your terminal. · 14:16:50 UTC')
    return el('footer', 'display:flex;align-items:center;gap:16px;min-height:34px;box-sizing:border-box;padding:6px 28px;border-top:1px solid %s;font:400 12px %s;flex-wrap:wrap' % (LINE, MONO), [left, right])


def submenu(groups):
    """groups: [(label, [(icon, text, file|None, active)])]"""
    out = ''
    for label, items in groups:
        if label:
            out += div('padding:14px 10px 6px;font-size:12px;color:%s' % DIM, label)
        rows = ''
        for ic, text, file, on in items:
            st = ('display:flex;align-items:center;gap:10px;height:32px;padding:0 10px;border-radius:8px;font-size:13px;font-weight:%d;text-decoration:none;' % (500 if on else 400))
            st += ('background:%s;color:%s;box-shadow:inset 0 0 0 1px %s;' % (SURF2, FG, LINE)) if on else 'color:%s;' % MUT
            rows += el('a', st, [icon(ic, 15, FG if on else DIM), text], href=(file + '.dc.html') if file else '#', cls='nv')
        out += div('display:flex;flex-direction:column;gap:2px', rows)
    return el('nav', 'flex:0 0 232px;box-sizing:border-box;border-right:1px solid %s;padding:6px 12px 18px' % LINE, out, aria_label='Section')


def shell(active, crumb_items, body, menu=None, right='', deco='', nav=None, who=None, status=None):
    inner = div('max-width:1240px;margin:0 auto;display:flex;flex-direction:column;gap:20px;position:relative;z-index:1', body)
    content = div('flex:999 1 480px;min-width:0;padding:28px 32px 36px;box-sizing:border-box;position:relative', deco, inner)
    row = div('display:flex;flex-wrap:wrap;flex:1', menu, content) if menu else div('display:flex;flex-direction:column;flex:1', content)
    main = div('flex:999 1 560px;min-width:0;display:flex;flex-direction:column;min-height:100vh', crumbs(crumb_items, right), row, statusbar(status))
    return div('display:flex;flex-wrap:wrap;min-height:100vh;background:%s;color:%s;font-family:%s;font-size:14px;line-height:1.5;-webkit-font-smoothing:antialiased' % (BG, FG, SANS),
               sidebar(active, nav, who), main)


HELMET = '''<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Geist:wght@400;500;600&family=Geist+Mono:wght@400;500&display=swap">
<style>
body{margin:0;background:#000}
x-dc{display:block}
*{box-sizing:border-box}
a{color:inherit;text-decoration:none}
.nv:hover{background:#0f0f0f!important;color:#ededed!important}
.bt:hover{background:#171717!important;border-color:#454545!important;color:#fff!important}
.bp:hover{background:#fff!important}
.rw:hover td,.rw:hover th{background:#0d0d0d}
.lk:hover{color:#fff!important}
input::placeholder{color:#8f8f8f}
.t{border-collapse:separate;border-spacing:0;overflow:clip;width:100%}
.t tbody tr:last-child td,.t tbody tr:last-child th{border-bottom:0}
@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(62,207,142,.55)}70%,100%{box-shadow:0 0 0 7px rgba(62,207,142,0)}}
@keyframes fill{from{width:0}}
@keyframes flow{to{stroke-dashoffset:-24}}
@keyframes spin{to{transform:rotate(360deg)}}
@keyframes ping{0%{transform:scale(.35);opacity:.9}100%{transform:scale(1);opacity:0}}
@media (prefers-reduced-motion:reduce){*{animation:none!important}}
</style>'''


def document(title, root, h, w=1440):
    meta = '<meta name="viewport" content="width=device-width, initial-scale=1">\n' if w < 1000 else ''
    return ('<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n' + meta + '<title>%s</title>\n<script src="./support.js"></script>\n</head>\n<body>\n<x-dc>\n<helmet>\n%s\n</helmet>\n%s\n</x-dc>\n'
            '<script type="text/x-dc" data-dc-script data-props=\'{"$preview":{"width":%d,"height":%d}}\'>\nclass Component extends DCLogic {\nrenderVals() {\nreturn {};\n}\n}\n</script>\n</body>\n</html>\n'
            % (title, HELMET, root, w, h))
