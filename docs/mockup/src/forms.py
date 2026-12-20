"""Form parts shared by the screens that the first design pass left out (pages6 and later).
Inline styles because the design editor edits them that way. No script anywhere. Made up names only."""
from kit import *
from parts import *


def f_input(label, value='', hint='', mono_=False, err=None, tail=None, ph=None, x='', off=False, typ='text', ok=False, h=38, bad=False):
    """A text field with its label, and under it a hint or, when err is set, the refusal in red."""
    fam = MONO if mono_ else SANS
    bd = rgba(RED, .85) if (err or bad) else (rgba(GREEN, .5) if ok else LINE2)
    glow = 'box-shadow:0 0 0 3px %s;' % rgba(RED, .14) if (err or bad) else ''
    dim_ = 'opacity:.45;' if off else ''
    inp = el('input', 'width:100%%;height:%dpx;box-sizing:border-box;background:%s;border:1px solid %s;%s%sborder-radius:8px;padding:0 %dpx 0 12px;color:%s;font:400 13px %s;outline:0'
             % (h, BG, bd, glow, dim_, 96 if tail else 12, FG, fam), '', type=typ, value=value, placeholder=ph, readonly='readonly', aria_label=label,
             aria_invalid='true' if err else None, disabled='disabled' if off else None)
    box = div('position:relative;display:flex;align-items:center', inp, div('position:absolute;right:10px;display:flex', tail)) if tail else inp
    if err:
        note = div('display:flex;gap:6px;align-items:flex-start;font-size:12px;line-height:1.45;color:%s' % RED, span('margin-top:2px;display:flex', icon('warn', 13)), err)
    else:
        note = span('font-size:12px;line-height:1.45;color:%s' % DIM, hint) if hint else ''
    return el('label', 'display:flex;flex-direction:column;gap:6px;min-width:0;%s' % x, [span('font-size:13px;font-weight:500', label), box, note])


def f_select(label, value, hint='', mono_=False, x=''):
    fam = MONO if mono_ else SANS
    box = div('display:flex;align-items:center;justify-content:space-between;gap:8px;height:38px;box-sizing:border-box;padding:0 12px;border:1px solid %s;'
              'border-radius:8px;background:%s;font:400 13px %s;color:%s' % (LINE2, BG, fam, FG), span('', value), span('color:%s;display:flex' % DIM, icon('updown', 14)))
    return div('display:flex;flex-direction:column;gap:6px;min-width:0;%s' % x, span('font-size:13px;font-weight:500', label), box,
               span('font-size:12px;line-height:1.45;color:%s' % DIM, hint) if hint else '')


def f_seg(label, items, hint=''):
    return div('display:flex;flex-direction:column;gap:6px;min-width:0', span('font-size:13px;font-weight:500', label),
               div('align-self:flex-start;max-width:100%;overflow-x:auto', seg(items)),
               span('font-size:12px;line-height:1.45;color:%s' % DIM, hint) if hint else '')


def sect(title, sub, *kids):
    """A section of a form: a hairline, a title, and its fields."""
    return div('display:flex;flex-direction:column;gap:16px;padding-top:22px;border-top:1px solid %s' % LINE,
               div('', div('font-size:14px;font-weight:600;letter-spacing:-.01em', title), div('font-size:12px;color:%s;margin-top:2px' % DIM, sub) if sub else ''), *kids)


def cols(*kids, min_w=220, gap=16):
    return div('display:flex;flex-wrap:wrap;gap:%dpx' % gap, *[div('flex:1 1 %dpx;min-width:0' % min_w, k) for k in kids])


def danger_btn(text, ic=None, x=''):
    return el('button', 'display:inline-flex;align-items:center;justify-content:center;gap:8px;height:34px;padding:0 14px;border-radius:8px;font:500 13px %s;'
              'white-space:nowrap;cursor:pointer;box-sizing:border-box;background:%s;color:%s;border:1px solid %s;%s' % (SANS, rgba(RED, .1), RED, rgba(RED, .45), x),
              [icon(ic, 15) if ic else '', text], type='button', cls='bt')


def effect(ic, title, text, c=MUT):
    """One line of 'what this does': a small icon tile, a title and a sentence."""
    return div('display:flex;gap:14px;padding:14px 0;border-top:1px solid %s' % LINE,
               div('width:30px;height:30px;border-radius:8px;border:1px solid %s;background:%s;color:%s;display:flex;align-items:center;justify-content:center;flex:none' % (LINE2, SURF2, c), icon(ic, 16)),
               div('min-width:0', div('font-size:13px;font-weight:600', title), div('font-size:13px;color:%s;margin-top:2px;line-height:1.5' % MUT, text)))


def access_pass(name, sub, facts, file_name, size_text, phrase=None):
    """The access pass of Setup 5, with the facts and the passphrase given."""
    star_bg = ('<svg viewBox="-60 -60 120 120" width="160" height="160" aria-hidden="true" style="position:absolute;right:-34px;top:-34px;opacity:.1">'
               '<path d="%s" fill="%s"/></svg>' % (star_path(0, 0, 56), FG))

    def fact_(k, v):
        return div('', div('font:500 10px %s;letter-spacing:.1em;color:%s' % (MONO, DIM), k), div('font:400 13px %s;color:%s;margin-top:2px' % (MONO, FG), v))
    left = div('position:relative;overflow:hidden;flex:1 1 300px;min-width:0;padding:24px 26px;display:flex;flex-direction:column;gap:16px;'
               'background-image:radial-gradient(#262626 1px,transparent 1px);background-size:14px 14px',
               star_bg, div('display:flex;align-items:center;gap:10px', logo(20), span('font:600 12px %s;letter-spacing:.3em' % MONO, 'ACCESS PASS')),
               div('', div('font-size:28px;font-weight:600;letter-spacing:-.03em;line-height:1.1', name), div('font-size:13px;color:%s;margin-top:4px' % MUT, sub)),
               div('display:flex;flex-wrap:wrap;gap:12px 28px;margin-top:auto', *[fact_(k, v) for k, v in facts]))
    pw = div('', div('font-size:12px;color:%s;margin-bottom:6px' % DIM, 'Passphrase, shown once'),
             div('display:flex;align-items:center;gap:10px;min-height:38px;padding:8px 12px;border:1px solid %s;border-radius:8px;background:%s;font:500 13px %s;line-height:1.45;overflow-wrap:anywhere' % (LINE3, BG, MONO),
                 phrase, span('margin-left:auto;color:%s' % DIM, icon('copy', 14)))) if phrase else ''
    right = div('flex:0 0 310px;box-sizing:border-box;padding:24px 22px;display:flex;flex-direction:column;gap:14px;border-left:2px dashed %s;background:%s' % (LINE3, SURF2),
                div('display:flex;align-items:flex-start;gap:10px', span('color:%s;margin-top:2px' % MUT, icon('file', 18)),
                    div('min-width:0', div('font:500 12px %s;overflow-wrap:anywhere' % MONO, file_name), div('font-size:12px;color:%s' % DIM, size_text))),
                btn('Download package', 'pri', 'download', x='width:100%;'), pw)

    def notch(pos):
        return span('position:absolute;left:calc(100%% - 310px - 11px);%s:-11px;width:22px;height:22px;border-radius:50%%;background:%s;border:1px solid %s;box-sizing:border-box' % (pos, SURF, LINE3))
    return div('position:relative;overflow:hidden;display:flex;flex-wrap:wrap;border:1px solid %s;border-radius:14px;background:%s' % (LINE3, SURF2), left, right, notch('top'), notch('bottom'))
