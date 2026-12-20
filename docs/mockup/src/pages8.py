"""Screens the first design pass left out, part 3: the pages for an error and for an empty list, inside the signed in shell.
The codes are those of C8 section 7 (`starwalk-error`): the page shows the code and fixed words, never text from the caller.
Made up names only. No script anywhere."""
from kit import *
from parts import *
from forms import *
from pages5 import star_mark


def err_card(status, code, title, text, *actions):
    return div(f'flex:1 1 300px;min-width:0;border:1px solid {LINE};border-radius:12px;padding:22px;background:{SURF};display:flex;flex-direction:column;gap:12px',
               div('display:flex;align-items:center;gap:8px', chip(str(status)), chip(code)),
               div('font-size:15px;font-weight:600;letter-spacing:-.01em', title), div(f'font-size:13px;color:{MUT};line-height:1.55', text),
               div('display:flex;gap:8px;flex-wrap:wrap;margin-top:auto;padding-top:8px', *actions))


def error_pages():
    big = div(f'border:1px solid {LINE};border-radius:14px;background:{SURF};padding:48px 32px 44px;display:flex;flex-direction:column;align-items:center;text-align:center;gap:14px',
              star_mark('done', 44), div('display:flex;gap:8px;margin-top:6px', chip('404'), chip('not_found')),
              el('h1', 'margin:0;font-size:30px;line-height:1.15;font-weight:600;letter-spacing:-.035em', 'We could not find that page'),
              div(f'color:{MUT};font-size:14px;max-width:52ch;line-height:1.55', 'The address may be wrong, or the page may have moved. Nothing was changed.'),
              div('display:flex;gap:10px;margin-top:8px;flex-wrap:wrap;justify-content:center', btn('Back to Home', 'pri', 'home', href='Main.dc.html'), btn('Go back', 'ghost')))
    head = div('', div(f'font:500 12px {MONO};color:{DIM};letter-spacing:.08em;text-transform:uppercase;margin-bottom:8px', 'Errors'),
               div('font-size:20px;font-weight:600;letter-spacing:-.02em', 'The same layout for every other error'),
               div(f'margin-top:6px;color:{MUT};font-size:14px;max-width:72ch', 'The page shows the status, the code from the answer, and fixed words. It never prints text that came from outside.'))
    grid = div('display:flex;flex-wrap:wrap;gap:16px',
               err_card(403, 'forbidden', 'Your role does not allow this', 'You are signed in as a Viewer. Viewers can look but cannot propose changes. Ask an admin if you need more.', btn('Back to Home', 'sec', 'home')),
               err_card(403, 'forbidden', 'This form is out of date', 'Every form carries a token tied to your session. Yours no longer matches, so nothing was sent. Reload the page and try again.', btn('Reload the page', 'sec', 'refresh')),
               err_card(429, 'rate', 'Too many requests', 'More than 120 requests came from you in a minute. Wait 20 seconds, then carry on.', btn('Try again in 20 s', 'sec', 'clock', x='opacity:.5;cursor:not-allowed')),
               err_card(500, 'internal', 'Something went wrong on Horizon', 'Nothing was changed. If it happens again, ask root on the Horizon host to run swh doctor.', btn('Back to Home', 'sec', 'home')),
               err_card(503, 'node_offline', 'app-1 is not connected', 'Servers connect out to Horizon, and app-1 has no session right now. Check that its agent is running.', btn('Open app-1', 'sec', 'server', href='Server.dc.html')),
               err_card(504, 'timeout', 'app-1 did not answer in time', 'Logs are fetched from the server, and Horizon waited 15 seconds. Try again.', btn('Try again', 'sec', 'refresh')))
    return shell('', [crumb('example-org'), crumb('Not found', False)], [big, head, grid])


def empty_card(ic, title, text, *actions, extra=''):
    return div(f'flex:1 1 300px;min-width:0;min-height:240px;border:1px dashed {LINE3};border-radius:12px;padding:28px 24px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:12px;text-align:center;background:{SURF}',
               div(f'width:40px;height:40px;border-radius:10px;border:1px solid {LINE2};background:{SURF2};color:{MUT};display:flex;align-items:center;justify-content:center', icon(ic, 20)),
               div('font-size:14px;font-weight:600', title), div(f'font-size:13px;color:{MUT};max-width:36ch;line-height:1.5', text), extra,
               div('display:flex;gap:8px;flex-wrap:wrap;justify-content:center;margin-top:4px', *actions))


def empty_states():
    head = page_head('Proposals', 'A proposal is a change waiting for people. It runs only after enough hardware keys have signed it and the server has checked its own policy.',
                     [btn('Filter', 'sec', 'filter'), btn('Propose change', 'pri', 'plus')], over='Inbox')
    tb = tabs([('Waiting for you', 0, True, None), ('Waiting for others', 0, False, None), ('Applied', 0, False, None), ('Expired', 0, False, None)])
    big = div(f'border:1px dashed {LINE3};border-radius:14px;background:{SURF};padding:56px 32px;display:flex;flex-direction:column;align-items:center;text-align:center;gap:12px',
              div(f'width:48px;height:48px;border-radius:12px;border:1px solid {LINE2};background:{SURF2};color:{MUT};display:flex;align-items:center;justify-content:center', icon('inbox', 24)),
              div('font-size:18px;font-weight:600;letter-spacing:-.02em', 'Nothing is waiting for you'),
              div(f'font-size:14px;color:{MUT};max-width:52ch;line-height:1.55', 'Proposals appear here when someone proposes a change. Your terminal shows the same list, and signing happens there with your security key.'),
              div('display:flex;gap:10px;margin-top:6px;flex-wrap:wrap;justify-content:center', btn('Propose change', 'pri', 'plus', href='NewResource.dc.html'), btn('How approvals work', 'ghost', rt='arrow')))
    more = div('', div(f'font:500 12px {MONO};color:{DIM};letter-spacing:.08em;text-transform:uppercase;margin-bottom:8px', 'Other empty pages'),
               div('font-size:20px;font-weight:600;letter-spacing:-.02em', 'Each says what is missing and what to do about it'))
    grid = div('display:flex;flex-wrap:wrap;gap:16px',
               empty_card('server', 'No servers yet', 'Add a server from your own computer. Horizon never connects to it, so there is nothing to open here.',
                          btn('Add a server', 'pri', 'plus', href='AddServer.dc.html'), extra=cmd('sw node add you@10.0.0.7 --name app-1')),
               empty_card('cube', 'Nothing runs on app-1 yet', 'Propose your first deploy. It runs only after enough hardware keys have signed it.', btn('Propose a deploy', 'pri', 'upload', href='ProposeDeploy.dc.html')),
               empty_card('log', 'No entries match these filters', 'Clear a filter to see more. Every change is still in the log, and nothing in it is edited.', btn('Clear filters', 'sec', 'x')),
               empty_card('key', 'You have no signing key yet', 'Register your security key, so servers know who may approve changes. You cannot approve without one.', btn('Register a key', 'pri', 'key', href='Keys.dc.html')),
               empty_card('term', 'No output yet', 'app-1 returned no log lines. The app may have printed nothing, or it may not have started.', btn('Fetch again', 'sec', 'refresh')),
               empty_card('sliders', 'No policy bundle has been sent', 'app-1 enforces the policy file on that server. Horizon has relayed no bundle, so it shows only the version and digest the server reports.', btn('About bundles', 'ghost', rt='arrow')))
    return shell('proposals', [crumb('example-org'), crumb('Proposals', False)], [head, tb, big, more, grid])


PAGES = [
    ('ErrorPages', 'Errors', error_pages, 1500),
    ('EmptyStates', 'Empty pages', empty_states, 1500),
]
