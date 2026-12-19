"""Higher level parts shared by several pages."""
from kit import *


def live(c=GREEN, size=8, pulse=True):
    anim = 'animation:pulse 2s infinite;' if (pulse and c == GREEN) else ''
    return span(f'display:inline-block;width:{size}px;height:{size}px;border-radius:50%;background:{c};flex:none;{anim}')


def kpi(label, value, unit, ic, visual, foot, tag='', vcolor=FG):
    top = div('display:flex;align-items:center;justify-content:space-between',
              span(f'font-size:13px;color:{MUT}', label), span(f'color:{DIM}', icon(ic, 16)))
    val = div('display:flex;align-items:flex-end;justify-content:space-between;gap:12px;margin:10px 0 12px',
              div('display:flex;align-items:baseline;gap:8px;min-width:0',
                  span(f'font-size:34px;font-weight:600;letter-spacing:-.04em;line-height:1;font-variant-numeric:tabular-nums;color:{vcolor}', value),
                  span(f'font-size:13px;color:{DIM};white-space:nowrap', unit)),
              visual)
    ft = div(f'display:flex;align-items:center;justify-content:space-between;gap:8px;margin:0 -18px -16px;padding:8px 18px;border-top:1px solid {LINE};background:#070707;font-size:12px;color:{DIM}',
             span('', foot), tag)
    return div(f'flex:1 1 240px;min-width:0;background:{SURF};border:1px solid {LINE};border-radius:12px;padding:16px 18px;overflow:hidden;box-sizing:border-box',
               top, val, ft)


def segbar(parts, w=96, h=8):
    total = float(sum(n for n, _ in parts))
    segs = ''
    for n, k in parts:
        wd = f'{n * 100 / total:.2f}%'
        if k == 'ok':
            st = f'background:{FG}'
        elif k == 'run':
            st = f'background:repeating-linear-gradient(135deg,{FG} 0 1px,transparent 1px 3px);box-shadow:inset 0 0 0 1px {FG}'
        else:
            st = f'background:{RED}'
        segs += span(f'display:block;height:{h}px;width:{wd};border-radius:2px;{st}')
    return div(f'display:flex;gap:2px;width:{w}px', segs)


def dots(states):
    out = ''
    for s in states:
        if s == 'off':
            out += span(f'width:13px;height:13px;border-radius:4px;border:1px dashed {DIM};box-sizing:border-box')
        else:
            out += span(f'width:13px;height:13px;border-radius:4px;background:{FG}')
    return div('display:flex;gap:4px', out)


def tickstrip(n=20, marks=(), red=(0,)):
    out = ''
    for i in range(n):
        c = RED if i in red else (FG if i in marks else LINE3)
        out += span(f'display:block;width:2px;height:{18 if (i in marks or i in red) else 12}px;background:{c};border-radius:1px')
    return div('display:flex;align-items:flex-end;gap:3px', out)


def act_badge(text, data=False):
    st = (f'display:inline-flex;align-items:center;height:22px;padding:0 8px;border-radius:6px;font:500 11px {MONO};letter-spacing:.06em;'
          f'text-transform:uppercase;border:1px solid {FG};color:{FG};white-space:nowrap;')
    if data:
        st += f'border-style:dashed;background:repeating-linear-gradient(135deg,rgba(255,255,255,.16) 0 1px,transparent 1px 5px);'
    return span(st, text)


def signer(name, state):
    if state == 'done':
        return span(f'display:inline-flex;align-items:center;gap:6px;height:26px;padding:0 10px 0 8px;border-radius:999px;border:1px solid {FG};font-size:12px', icon('check', 13, GREEN, 2.4), name)
    if state == 'you':
        return span(f'display:inline-flex;align-items:center;gap:6px;height:26px;padding:0 10px 0 8px;border-radius:999px;border:1px dashed {FG};font-size:12px;font-weight:500', icon('key', 13), name)
    return span(f'display:inline-flex;align-items:center;gap:6px;height:26px;padding:0 10px;border-radius:999px;border:1px dashed {LINE3};font-size:12px;color:{MUT}', name)


def rail(steps, gap=10):
    """Vertical progress rail. steps: [(state, title, sub, time)]; state is done, now or todo."""
    out = ''
    n = len(steps)
    for i, (st, t, sub, tm) in enumerate(steps):
        last = i == n - 1
        if st == 'done':
            circ = span(f'width:20px;height:20px;border-radius:50%;background:{FG};color:#000;display:flex;align-items:center;justify-content:center;flex:none', icon('check', 12, None, 2.8))
        elif st == 'now':
            circ = span(f'width:20px;height:20px;border-radius:50%;border:2px solid {FG};display:flex;align-items:center;justify-content:center;flex:none;box-sizing:border-box;box-shadow:0 0 0 4px rgba(255,255,255,.08)',
                        span(f'width:6px;height:6px;border-radius:50%;background:{GREEN};animation:pulse 2s infinite'))
        else:
            circ = span(f'width:20px;height:20px;border-radius:50%;border:1px dashed {DIM};flex:none;box-sizing:border-box')
        line = '' if last else div(f'width:0;flex:1;min-height:14px;margin:4px 0 4px;border-left:1px {"solid" if st == "done" else "dashed"} {FG if st == "done" else LINE3}')
        left = div('display:flex;flex-direction:column;align-items:center', circ, line)
        right = div(f'flex:1;min-width:0;display:flex;justify-content:space-between;gap:12px;padding-bottom:{0 if last else gap}px',
                    div('min-width:0', div(f'font-size:13px;font-weight:500;color:{FG if st != "todo" else MUT}', t), div(f'font-size:12px;color:{DIM}', sub)),
                    span(f'font:400 12px {MONO};color:{DIM};white-space:nowrap;padding-top:2px', tm))
        out += div('display:flex;gap:14px', left, right)
    return div('', out)


def attn_item(ic, tone, title, sub, href='#'):
    c = TONE[tone]
    return el('a', f'display:flex;align-items:flex-start;gap:12px;padding:10px 8px;margin:0 -8px;border-radius:8px;text-decoration:none', [
        div(f'width:28px;height:28px;border-radius:8px;border:1px solid {rgba(c, .3)};background:{rgba(c, .1)};color:{c};display:flex;align-items:center;justify-content:center;flex:none', icon(ic, 15)),
        div('min-width:0;flex:1', div('font-size:13px;font-weight:500', title), div(f'font-size:12px;color:{DIM};margin-top:2px', sub)),
        span(f'color:{DIM};margin-top:5px', icon('chevr', 14))], href=href, cls='nv')


def feed_item(time, who, what, receipt=''):
    return div(f'display:flex;gap:12px;padding:10px 0;border-top:1px solid {LINE};align-items:flex-start',
               span(f'font:400 12px {MONO};color:{DIM};flex:0 0 40px;padding-top:2px', time),
               div('min-width:0;flex:1', div('font-size:13px', span(f'font-weight:500', who + ' '), span(f'color:{MUT}', what)),
                   div('margin-top:4px', receipt) if receipt else ''))


def receipt(text, kind='ok'):
    c = {'ok': FG, 'rb': FG, 'mute': MUT}[kind]
    st = f'display:inline-flex;align-items:center;gap:5px;height:20px;padding:0 8px;border-radius:999px;font-size:11px;white-space:nowrap;color:{c};border:1px {"dashed" if kind == "rb" else "solid"} {LINE2 if kind == "mute" else LINE3}'
    ic = icon('check', 11, GREEN, 2.6) if kind == 'ok' else (icon('undo', 11, AMBER, 2) if kind == 'rb' else '')
    return span(st, ic, text)


def searchbox(ph, w=260):
    ww = f'{w}px' if w else '100%'
    return div(f'display:flex;align-items:center;gap:8px;height:34px;padding:0 10px;width:{ww};max-width:100%;box-sizing:border-box;background:{SURF};border:1px solid {LINE2};border-radius:8px;color:{DIM}',
               icon('search', 15),
               el('input', f'flex:1;min-width:0;background:transparent;border:0;outline:0;color:{FG};font:400 13px {SANS}', '', type='search', placeholder=ph, aria_label=ph))


def pixel_tile(seed, size=40):
    """A small dot-matrix identicon, symmetric, white on near black."""
    import random
    rnd = random.Random(seed)
    cells = []
    for y in range(5):
        for x in range(3):
            if rnd.random() > .45:
                cells.append((x, y))
                if x < 2:
                    cells.append((4 - x, y))
    dots_ = ''.join(f'<circle cx="{x * 4 + 4}" cy="{y * 4 + 4}" r="1.35"/>' for x, y in cells)
    return (f'<svg viewBox="0 0 20 20" width="{size}" height="{size}" aria-hidden="true" style="flex:none;background:{SURF2};border:1px solid {LINE2};border-radius:10px;fill:{FG}">{dots_}</svg>')


def seg(items):
    """Segmented control. items: [(label, active)]"""
    out = ''
    for label, on in items:
        out += span(f'display:inline-flex;align-items:center;height:28px;padding:0 12px;border-radius:6px;font-size:13px;font-weight:500;'
                    + (f'background:{FG};color:#000' if on else f'color:{MUT}'), label)
    return div(f'display:inline-flex;gap:2px;padding:3px;border:1px solid {LINE2};border-radius:9px;background:{SURF}', out)


def callout(ic, title, text, tone='mute'):
    c = TONE[tone]
    return div(f'display:flex;gap:12px;padding:14px 16px;border:1px solid {LINE2 if tone == "mute" else rgba(c, .3)};border-radius:10px;background:{SURF2 if tone == "mute" else rgba(c, .06)}',
               span(f'color:{c if tone != "mute" else FG};margin-top:1px', icon(ic, 16)),
               div('min-width:0', div('font-size:13px;font-weight:600', title), div(f'font-size:13px;color:{MUT};margin-top:2px', text)))
