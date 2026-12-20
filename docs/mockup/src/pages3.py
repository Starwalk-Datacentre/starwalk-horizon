"""Servers and the map, Server detail, Monitor."""
import math
import random
from kit import *
from parts import *


def usage_cell(p):
    return div('display:flex;align-items:center;gap:10px', div('width:64px;flex:none', gauge(p, h=8)), span(f'font:400 12px {MONO};color:{MUT}', f'{p}%'))


# ------------------------------------------------------------------ Servers
def servers():
    head = page_head('Servers', 'Servers connect out to Horizon with their own certificates. Horizon never connects to them, and holds no key that could.',
                     [searchbox('Search servers', 220), btn('Add a server', 'pri', 'plus', href='AddServer.dc.html')], over='Infrastructure')
    glow = div('position:relative;width:100%;max-width:580px;margin:0 auto', constellation('map'), constellation_labels())
    legend = div('display:flex;flex-wrap:wrap;gap:6px 18px;margin-top:12px;font-size:12px;color:' + MUT,
                 span('display:inline-flex;align-items:center;gap:8px', span(f'width:8px;height:8px;border-radius:50%;background:{FG}'), 'reporting'),
                 span('display:inline-flex;align-items:center;gap:8px', span(f'width:8px;height:8px;border-radius:50%;border:1px dashed {DIM};box-sizing:border-box'), 'silent'),
                 span('display:inline-flex;align-items:center;gap:8px', span(f'width:10px;height:10px;border-radius:50%;border:1px solid {AMBER};box-sizing:border-box'), 'needs attention'),
                 span('display:inline-flex;align-items:center;gap:8px', span(f'width:10px;height:10px;border-radius:50%;border:1px dashed {FG};box-sizing:border-box'), 'deploying'),
                 span(f'color:{DIM}', 'Lines flow from each server to the platform: sessions are opened from the server side.'))
    mapcard = card(div('', glow, legend), 'Fleet map', 'Live mTLS sessions, drawn as a star chart', 'net', right=seg([('Map', True), ('List', False)]), flex='3 1 560px')
    side = div('flex:2 1 320px;min-width:0;display:flex;flex-direction:column;gap:16px',
               card(div('display:flex;flex-direction:column;gap:16px',
                        *[div('', div('display:flex;justify-content:space-between;margin-bottom:8px;font-size:13px', span(f'color:{MUT}', l), span(f'font:500 13px {MONO}', v)), gauge(p))
                          for l, v, p in [('CPU, fleet average', '34%', 34), ('Memory', '61%', 61), ('Disk', '48%', 48)]]),
                    'Fleet load', 'Average across the 6 reporting servers', 'pulse'),
               card(kv([('Reporting', '6 of 7'), ('Policy', 'v7 on 6 · unknown on edge-2'), ('Agent', '0.4.2 on all 7'), ('Certificates', 'renew at 3 days left'), ('Opt-in powers', 'none switched on')], 108),
                    'Fleet facts', None, 'server'))
    rowa = div('display:flex;flex-wrap:wrap;gap:16px;align-items:stretch', mapcard, side)

    def r(name, role, status, c, m, d, apps, pol, last):
        return [div('display:flex;align-items:center;gap:10px', icon('server', 15, DIM), span('font-weight:500', name)), span(f'color:{MUT}', role), status,
                usage_cell(c) if c is not None else span(f'color:{DIM}', 'no data'), usage_cell(m) if m is not None else span(f'color:{DIM}', 'no data'),
                usage_cell(d) if d is not None else span(f'color:{DIM}', 'no data'), mono(str(apps), MUT), mono(pol, MUT), span(f'color:{DIM}', last)]
    rows = [r('edge-1', 'edge', pill('Reporting', 'ok'), 18, 41, 33, 2, 'v7', '8 s'), r('web-1', 'web', pill('Reporting', 'ok'), 34, 52, 47, 1, 'v7', '11 s'),
            r('web-2', 'web', pill('Deploying', 'info'), 29, 49, 45, 1, 'v7', '6 s'), r('app-1', 'app', pill('Reporting', 'ok'), 22, 63, 38, 1, 'v7', '9 s'),
            r('app-2', 'app', pill('Memory 88%', 'warn'), 57, 88, 41, 3, 'v7', '12 s'), r('db-1', 'data', pill('Reporting', 'ok'), 41, 71, 64, 3, 'v7', '7 s'),
            r('edge-2', 'edge', pill('Silent 14 min', 'bad'), None, None, None, 2, 'unknown', '14:02')]
    for row in rows:
        row[0] = el('a', 'display:block;text-decoration:none', row[0], href='Server.dc.html', cls='lk')
    tbl = card_flush(table(['Server', 'Role', 'Status', 'CPU', 'Memory', 'Disk', 'Apps', 'Policy', 'Last report'], rows, [13, 7, 15, 14, 14, 14, 6, 8, 9]),
                     'All servers', '7 enrolled', 'server', right=btn('Filter', 'sec', 'filter'))
    return shell('servers', [crumb('example-org'), crumb('Servers', False)], [head, rowa, tbl])


# ------------------------------------------------------------------ Server detail
def server_menu(active):
    g = [('Settings', [('server', 'General', 'Server', 'general'), ('sliders', 'Policy', 'Policy', 'policy'), ('lock', 'Agent and certificate', None, 'agent'), ('cube', 'Resources on it', None, 'res')]),
         ('Observe', [('pulse', 'Metrics', 'Monitor', 'metrics'), ('log', 'Agent reports', None, 'reports')]),
         ('Operations', [('refresh', 'Maintenance', None, 'maint'), ('trash', 'Remove server', 'RemoveServer', 'remove')]),
         ('Security', [('shield', 'Opt-in powers', None, 'powers')])]
    return submenu([(lab, [(i, t, f, k == active) for i, t, f, k in items]) for lab, items in g])


def fact(label, value):
    return div('flex:1 1 220px;min-width:0', div(f'font-size:12px;color:{DIM}', label), div('font-size:14px;font-weight:500;margin-top:3px', value))


def server_detail():
    head_icon = div(f'width:44px;height:44px;border-radius:10px;background:{SURF2};border:1px solid {LINE2};display:flex;align-items:center;justify-content:center;color:{FG};flex:none', icon('server', 22))
    facts = div('flex:2 1 420px;min-width:0;display:flex;flex-wrap:wrap;gap:20px 24px;align-content:flex-start',
                fact('Operating system', 'Debian 13 (trixie)'), fact('Architecture', 'x86_64'), fact('Kernel', '6.12.48-amd64'),
                fact('CPU cores', '8'), fact('Memory', '15.6 GB'), fact('Container runtime', 'Podman 5.4, rootless'),
                fact('Agent', '0.4.2'), fact('Up since', '2026-11-30 03:12 UTC'), fact('Address', '10.0.0.31, for reference'))
    gauges = div(f'flex:1 1 260px;min-width:0;display:flex;flex-direction:column;gap:16px;padding-left:28px;border-left:1px solid {LINE}',
                 *[div('', div('display:flex;justify-content:space-between;margin-bottom:8px;font-size:13px', span(f'display:inline-flex;align-items:center;gap:8px;color:{MUT}', icon(i, 15), l), span(f'font:500 13px {MONO}', v)), gauge(p))
                   for i, l, v, p in [('cpu', 'CPU', '22%', 22), ('ram', 'Memory', '9.8 of 15.6 GB', 63), ('disk', 'Disk', '38%', 38)]])
    overview = card(div('',
                        div('display:flex;flex-wrap:wrap;align-items:center;gap:14px;padding-bottom:18px;margin-bottom:20px;border-bottom:1px solid ' + LINE, head_icon,
                            div('flex:1 1 280px;min-width:0', el('h1', 'margin:0;font-size:22px;font-weight:600;letter-spacing:-.025em', 'app-1'),
                                div(f'font-size:13px;color:{MUT};margin-top:2px', 'The agent reported 9 s ago and its mTLS session is valid.')),
                            div('display:flex;gap:8px', ibtn('refresh', 'Refresh'), pill('Reporting', 'ok', True, 'height:34px;padding:0 14px'))),
                        div('display:flex;flex-wrap:wrap;gap:24px', facts, gauges)),
                    None, None, None)
    session = card(div('',
                       kv([('Certificate', mono('node-app-1', FG)), ('Issued by', 'StarWalk CA, intermediate'), ('Serial', mono('5c1e…9a02', FG)), ('Expires', 'in 5 days, renews at 3'), ('Last report', '9 s ago'), ('Direction', 'app-1 connects out to Horizon')], 110),
                       div(f'margin-top:14px;font-size:12px;color:{DIM}', 'Horizon never connects to app-1. It holds no key that could log in there.')),
                   'Agent session', 'Mutual TLS with a certificate from your CA', 'lock', right=pill('Valid', 'ok'), flex='1 1 340px')
    policy = card(div('',
                      div('display:flex;flex-direction:column;gap:10px',
                          *[div('display:flex;gap:10px;font-size:13px', icon('check', 15, GREEN, 2.2), t) for t in [
                              'Production needs 2 different signers, staging 1', 'Images by digest only, from registry.example.com', 'Rootless, one user per app, no host paths',
                              'Up to 8 GB of memory for all apps together', 'Opt-in powers: none switched on']]),
                      div(f'display:flex;align-items:center;gap:8px;margin-top:16px;padding-top:14px;border-top:1px solid {LINE};font-size:12px;color:{DIM}', icon('lock', 13), 'Only root on app-1 can edit this file.',
                          el('a', f'margin-left:auto;color:{FG};text-decoration:none;display:inline-flex;align-items:center;gap:6px', ['Open policy', icon('arrow', 13)], href='Policy.dc.html', cls='lk'))),
                  'Policy v7', 'Written by the owner of this server', 'sliders', flex='1 1 340px')
    res = card_flush(table(['Resource', 'Project', 'State', 'Memory', 'Restarts'], [
        [div('display:flex;align-items:center;gap:10px', icon('cube', 15, DIM), span('font-weight:500', 'shop-api')), 'shop / production', pill('Running (healthy)', 'ok'), usage_cell(63), mono('0', MUT)],
        [div('display:flex;align-items:center;gap:10px', icon('cube', 15, DIM), span('font-weight:500', 'shop-api-migrate')), 'shop / production', pill('Exited (0)', 'mute'), span(f'color:{DIM}', 'idle'), mono('0', MUT)]],
        [28, 22, 20, 20, 10]), 'Resources on app-1', '2 containers', 'cube')
    row = div('display:flex;flex-wrap:wrap;gap:16px;align-items:stretch', session, policy)
    crumbs_ = [crumb('example-org'), crumb('Servers'), crumb('app-1'), pill('Reporting', 'ok', True, 'height:26px')]
    return shell('servers', crumbs_, [overview, row, res], menu=server_menu('general'), right=btn('Actions', 'pri', rt='chev'))


# ------------------------------------------------------------------ Monitor
def series(base, amp, spikes, seed, phase=0.0):
    rnd = random.Random(seed)
    out = []
    for i in range(24):
        v = base + amp * math.sin(i / 24.0 * 2 * math.pi * 1.5 + phase) + rnd.uniform(-amp * .35, amp * .35)
        for idx, mag in spikes:
            if i == idx:
                v += mag
        out.append(max(24, v))
    return out


def latency_chart():
    W, H, L, R, T, B = 760, 300, 46, 14, 14, 30
    ymax = 300.0
    xs = [L + i * (W - L - R) / 23.0 for i in range(24)]
    y = lambda v: T + (ymax - v) * (H - T - B) / ymax
    data = [('shop-web', BLUE, series(168, 14, [(18, 62)], 3)), ('shop-api', TEAL, series(128, 10, [(14, 30)], 7, 1.2)),
            ('grafana', AMBER, series(96, 16, [(22, 55)], 11, 2.1)), ('docs', PURPLE, series(60, 8, [], 5, .4))]
    g = ''
    for v in (0, 100, 200, 300):
        yy = y(v)
        g += f'<line x1="{L}" y1="{yy:.1f}" x2="{W - R}" y2="{yy:.1f}" stroke="{LINE}" stroke-dasharray="3 5"/><text x="{L - 10}" y="{yy + 4:.1f}" text-anchor="end" fill="{DIM}" font-family="{MONO}" font-size="11">{v}</text>'
    for i, lab in [(0, '15:00'), (4, '19:00'), (8, '23:00'), (12, '03:00'), (16, '07:00'), (20, '11:00'), (23, 'now')]:
        g += f'<text x="{xs[i]:.1f}" y="{H - 8}" text-anchor="middle" fill="{DIM}" font-family="{MONO}" font-size="11">{lab}</text>'
    defs = f'<defs><linearGradient id="lat-a" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="{BLUE}" stop-opacity=".22"/><stop offset="1" stop-color="{BLUE}" stop-opacity="0"/></linearGradient></defs>'
    paths = ''
    for k, (name, col, vals) in enumerate(data):
        pts = [(xs[i], y(v)) for i, v in enumerate(vals)]
        d = smooth(pts)
        if k == 0:
            paths += f'<path d="{d} L{xs[-1]:.1f},{y(0):.1f} L{xs[0]:.1f},{y(0):.1f} Z" fill="url(#lat-a)" stroke="none"/>'
        paths += f'<path d="{d}" fill="none" stroke="{col}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>'
    hi = 21
    scrub = f'<line x1="{xs[hi]:.1f}" y1="{T}" x2="{xs[hi]:.1f}" y2="{H - B}" stroke="{LINE3}"/>'
    for name, col, vals in data:
        scrub += f'<circle cx="{xs[hi]:.1f}" cy="{y(vals[hi]):.1f}" r="4" fill="{BG}" stroke="{col}" stroke-width="2"/>'
    svg = f'<svg viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" aria-label="p95 response time by app over 24 hours, in milliseconds" style="display:block;width:100%;height:auto">{defs}{g}{paths}{scrub}</svg>'
    left = '%.2f%%' % (xs[hi] * 100.0 / W)
    tip = div(f'position:absolute;left:{left};top:6%;transform:translateX(calc(-100% - 14px));background:{SURF2};border:1px solid {LINE2};border-radius:10px;padding:10px 12px;min-width:176px;box-shadow:0 10px 30px rgba(0,0,0,.6)',
              div(f'font:400 11px {MONO};color:{DIM};margin-bottom:8px', 'Fri 18 Dec, 12:00 UTC'),
              *[div('display:flex;align-items:center;justify-content:space-between;gap:16px;font-size:12px;line-height:1.9',
                    span(f'display:inline-flex;align-items:center;gap:8px;color:{MUT}', span(f'width:8px;height:8px;border-radius:2px;background:{col}'), name), span(f'font:500 12px {MONO}', f'{vals[hi]:.0f} ms')) for name, col, vals in data])
    leg = div('display:flex;flex-wrap:wrap;gap:6px 18px;margin-bottom:10px;font-size:12px;color:' + MUT,
              *[span('display:inline-flex;align-items:center;gap:8px', span(f'width:10px;height:3px;border-radius:2px;background:{col}'), name) for name, col, _ in data])
    return div('', leg, div('position:relative', svg, tip))


def monitor():
    head = page_head('Monitor', 'Latency, load and anomalies across the fleet, as the agents report them.',
                     [seg([('24 h', True), ('7 d', False), ('30 d', False)]), btn('Export', 'sec', 'download')], over='Infrastructure')
    spark = lambda v, c=FG: sparkline(v, 96, 30, c, True)
    k = div('display:flex;flex-wrap:wrap;gap:16px',
            kpi('p95 response time', '187', 'ms', 'clock', spark([160, 172, 168, 181, 190, 178, 186, 232, 201, 187], BLUE), 'last 24 h, all apps', delta('+3%', 'warn')),
            kpi('Error rate', '0.12', '%', 'warn', spark([.2, .18, .15, .3, .14, .12, .13, .11, .12, .12], TEAL), 'last 24 h', delta('-0.04', 'ok')),
            kpi('Fleet CPU', '34', '%', 'cpu', spark([30, 27, 24, 19, 16, 22, 38, 44, 47, 46, 42, 34], PURPLE), '6 reporting servers', delta('+2%', 'mute')),
            kpi('Network', '1.2', 'Gbps', 'net', spark([.9, 1.0, 1.1, 1.3, 1.2, 1.4, 1.1, 1.2], AMBER), 'in and out', delta('+0.1', 'ok')))
    chart = card(latency_chart(), 'Response time', 'p95 by app, last 24 hours', 'clock', right=seg([('Line', True), ('Area', False)]), flex='3 1 560px')
    usage = card(div('display:flex;flex-direction:column;gap:16px',
                     *[div('', div('display:flex;justify-content:space-between;margin-bottom:8px;font-size:13px', span(f'color:{MUT}', l), span(f'font:500 13px {MONO};color:{RED if p >= 85 else AMBER if p >= 70 else FG}', f'{p}%')), gauge(p))
                       for l, p in [('CPU load', 34), ('Memory', 61), ('Disk I/O', 82), ('Network transmit', 48)]],
                     callout('warn', '2 minor anomalies found', 'grafana reached its memory limit at 13:42. edge-2 stopped reporting at 14:02.', 'warn')),
                 'Resource usage', '24 hour average', 'cpu', flex='2 1 320px')
    row = div('display:flex;flex-wrap:wrap;gap:16px;align-items:stretch', chart, usage)

    def r(name, role, st, c, m, d, net, up):
        return [span('font-weight:500', name), span(f'color:{MUT}', role), st, usage_cell(c), usage_cell(m), usage_cell(d), mono(net, MUT), mono(up, MUT)]
    rows = [r('app-2', 'app', pill('Warning', 'warn'), 57, 88, 41, '0.4 Gbps', '99.20%'), r('db-1', 'data', pill('Healthy', 'ok'), 41, 71, 64, '0.2 Gbps', '99.99%'),
            r('app-1', 'app', pill('Healthy', 'ok'), 22, 63, 38, '0.3 Gbps', '99.97%'), r('web-1', 'web', pill('Healthy', 'ok'), 34, 52, 47, '0.5 Gbps', '99.99%'),
            [span('font-weight:500', 'edge-2'), span(f'color:{MUT}', 'edge'), pill('Silent', 'bad'), span(f'color:{DIM}', 'no data'), span(f'color:{DIM}', 'no data'), span(f'color:{DIM}', 'no data'), mono('0', DIM), mono('98.40%', MUT)]]
    tbl = card_flush(table(['Server', 'Role', 'Status', 'CPU', 'Memory', 'Disk', 'Network', 'Uptime'], rows, [12, 8, 12, 16, 16, 16, 10, 10]),
                     'Busiest servers', 'Sorted by memory', 'server', right=btn('All servers', 'ghost', rt='arrow', href='Servers.dc.html'))
    return shell('monitor', [crumb('example-org'), crumb('Monitor', False)], [head, k, row, tbl])


PAGES = [
    ('Servers', 'Servers', servers, 1200),
    ('Server', 'app-1', server_detail, 1000),
    ('Monitor', 'Monitor', monitor, 1200),
]
