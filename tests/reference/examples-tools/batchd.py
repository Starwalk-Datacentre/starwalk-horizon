"""Batch D: reference schemas, frames, worked examples and checks for C10, internal interfaces.

Run it from anywhere with: python3 -I tests/reference/examples-tools/batchd.py
It reads the public examples of earlier batches and writes docs/contracts/examples/internal/.
Every key in it is a test value made from a fixed label. Never part of the product.
"""
import hashlib
import os
import random
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REF = os.path.dirname(HERE)                       # tests/reference
ROOT = os.path.dirname(os.path.dirname(REF))      # the repository
sys.path.insert(0, REF)                           # python3 -I does not put the script's folder on the path
import swtext as sw                               # noqa: E402
from swvec import authorized_line, pubkey_blob_ed25519, secret_to_public  # noqa: E402

EX = os.path.join(ROOT, 'docs', 'contracts', 'examples')
OUT = os.path.join(EX, 'internal')
os.makedirs(OUT, exist_ok=True)
sw.T['hex64'] = sw.rx(r'[0-9a-f]{64}')            # a 32 byte seed in lowercase hex, only in starwalk-nodekey


def S(fmt, top, sections=None):
    return {'format': fmt, 'versions': {1}, 'top': top, 'sections': sections or []}


def rd(*parts):
    return open(os.path.join(EX, *parts), 'rb').read()


def dg(b):
    return 'sha256:' + hashlib.sha256(b).hexdigest()


# ------------------------------------------------------------------ the schemas (every key is optional in the two call formats)
HCALL = S('starwalk-hcall', [('kind', 'enum:intent,bundle', False), ('id', 'id', False), ('app', 'name', False), ('lines', 'range:1-1000', False),
                             ('since', 'time', False), ('digest', 'digest', False), ('epoch', 'uint', False), ('rseq', 'uint', False),
                             ('cert_expires', 'time', False), ('node', 'name', False), ('replace', 'bool', False), ('owner', 'bool', False)])
ICALL = S('starwalk-icall', [('org', 'text', False), ('address', 'host', False), ('name', 'name', False), ('node', 'name', False),
                             ('public_key', 'pubkey_sw', False), ('serial', 'serial', False), ('digest', 'digest', False), ('kind', 'enum:person,node', False),
                             ('who', 'name', False), ('reason', 'code', False), ('passphrase', 'text', False)])
NODESTATE = S('starwalk-nodestate',
              [('node', 'name', True), ('epoch', 'uint', True), ('seq', 'uint', True), ('bundle_version', 'uint', False), ('bundle_digest', 'digest', False),
               ('quarantine_until', 'time', False), ('created', 'time', True)],
              [('app', True, [('environment', 'name', True), ('generation', 'uint', True), ('port', 'port', False), ('user', 'name', True),
                              ('removed', 'time', False), ('open_id', 'id', False), ('open_digest', 'digest', False), ('open_action', 'enum:deploy,remove', False)]),
               ('seen', True, [('expires', 'time', True)])])
NODEKEY = S('starwalk-nodekey', [('public', 'pubkey_sw', True), ('seed', 'hex64', True)])
ISSUERSTATE = S('starwalk-issuerstate', [('org', 'text', True), ('address', 'host', True), ('created', 'time', True)])
NODERECORD = S('starwalk-noderecord', [('node', 'name', True), ('report_key', 'pubkey_sw', True), ('state', 'enum:active,revoked', True),
                                       ('enrolled', 'time', True), ('by', 'name', True), ('changed', 'time', True)])
NODESERIALS = S('starwalk-nodeserials', [('node', 'name', True), ('serial', 'serial', True), ('issued', 'time', True),
                                         ('previous', 'serial', False), ('previous_issued', 'time', False)])
STORED = S('starwalk-stored', [('epoch', 'uint', True), ('rseq', 'uint', True)])      # C5, reused for the position files
ERROR = S('starwalk-error', [('code', 'code', True), ('retry', 'uint', False)])        # C8, reused for every refusal

# the rules a call must meet after it parses: (required keys, optional keys)
HRULES = {'decide': ({'kind'}, set()), 'find': ({'digest'}, set()), 'receipts': ({'epoch', 'rseq'}, set()), 'report': ({'cert_expires'}, set()),
          'logs': ({'id', 'app'}, {'lines', 'since'}), 'enrol-begin': ({'node'}, {'replace'}), 'enrol-finish': ({'owner'}, set()),
          'install-bundle': (set(), set()), 'reload': (set(), set()), 'key': (set(), set())}
IRULES = {'init': ({'org', 'address'}, set()), 'issue-person': ({'name'}, set()), 'issue-node': ({'node', 'public_key'}, set()),
          'revoke': ({'kind', 'who', 'reason'}, {'serial'}), 'server-certs': (set(), set()), 'export-keys': ({'reason'}, set())}
HANSWER = {'receipts': {'epoch', 'rseq'}}
IANSWER = {'issue-person': {'serial', 'digest', 'passphrase'}, 'issue-node': {'serial'}}
IREASONS = {'revoke': {'revoked', 'replaced', 'lost', 'left', 'recovered'}, 'export-keys': {'seal', 'backup'}}
IALLOW = {'issuer.sock': {'swh-web': {'issue-person', 'issue-node', 'revoke'}, 'swh-agent': {'issue-node'}},
          'issuer-setup.sock': {'swh-setup': {'init', 'issue-person'}},
          'issuer-root.sock': {'root': {'issue-person', 'issue-node', 'revoke', 'server-certs', 'export-keys'}}}


def check_call(raw, schema, rules, verb):
    doc = sw.check(raw, schema)
    keys = set(doc['top']) - {'format', 'version'}
    req, opt = rules[verb]
    if not req <= keys or not keys <= req | opt:
        raise sw.Refuse('bad_format: keys of ' + verb)
    if schema is ICALL and verb in IREASONS and doc['top']['reason'] not in IREASONS[verb]:
        raise sw.Refuse('bad_format: reason')
    if schema is ICALL and verb == 'revoke' and (doc['top']['kind'] == 'person') != ('serial' in doc['top']):
        raise sw.Refuse('bad_format: a serial goes with kind person only')
    return doc


def nodeserials_rules(raw):
    doc = sw.check(raw, NODESERIALS)
    top = doc['top']
    if ('previous' in top) != ('previous_issued' in top):
        raise sw.Refuse('bad_format: previous and previous_issued go together')
    if 'previous' in top and (top['previous'] == top['serial'] or int(top['previous_issued']) >= int(top['issued'])):
        raise sw.Refuse('bad_format: previous must be an older, other serial')
    return doc


def check_answer(raw, schema, answers, verb):
    doc = sw.check(raw, schema)
    if set(doc['top']) - {'format', 'version'} != answers.get(verb, set()):
        raise sw.Refuse('bad_format: keys of the answer to ' + verb)
    return doc


def issuer_allowed(sock, user, op):
    return op in IALLOW.get(sock, {}).get(user, set())


def nodestate_rules(raw):
    """What the helper checks after the document parses (C10 6.1)."""
    doc = sw.check(raw, NODESTATE)
    t = doc['top']
    apps = [(n, g) for k, n, g in doc['sections'] if k == 'app']
    seen = [n for k, n, g in doc['sections'] if k == 'seen']
    if len(apps) > 200 or len(seen) > 250:
        raise sw.Refuse('too_large')
    if ('bundle_version' in t) != ('bundle_digest' in t):
        raise sw.Refuse('bad_format: bundle pair')
    ports, users = set(), set()
    for name, g in apps:
        opens = [k for k in ('open_id', 'open_digest', 'open_action') if k in g]
        if opens and len(opens) != 3:
            raise sw.Refuse('bad_format: open record')
        if 'removed' in g and ('port' in g or opens):
            raise sw.Refuse('bad_format: removed app')
        if 'port' in g and (int(g['port']) < 1024 or g['port'] in ports):
            raise sw.Refuse('bad_format: port')
        if not sw.re.match(r'^swa-[0-9a-f]{16}$', g['user']) or g['user'] in users:
            raise sw.Refuse('bad_format: user')
        ports.add(g.get('port'))
        users.add(g['user'])
    return doc


# ------------------------------------------------------------------ local frames: the layout of C5 frames, other type tables
FRAME_AGENT = {0x01: ('decide', (3, 10), 262144), 0x02: ('find', (1, 1), 2048), 0x03: ('receipts', (1, 1), 2048), 0x04: ('report', (1, 1), 2048), 0x05: ('logs', (1, 1), 2048)}
FRAME_ROOT = {0x11: ('enrol-begin', (1, 1), 2048), 0x12: ('enrol-finish', (5, 6), 98304), 0x13: ('install-bundle', (3, 5), 81920), 0x14: ('reload', (1, 1), 2048), 0x15: ('key', (1, 1), 2048)}
FRAME_ANSWER = {0x80: ('OK', (1, 32), 528384), 0x81: ('ERROR', (1, 1), 1024)}
FRAME_ISSUER = {0x01: ('init', (1, 1), 2048), 0x02: ('issue-person', (1, 1), 2048), 0x03: ('issue-node', (1, 1), 2048), 0x04: ('revoke', (1, 1), 2048),
                0x05: ('server-certs', (1, 1), 2048), 0x06: ('export-keys', (1, 1), 2048)}


def pack(ftype, parts):
    return bytes([ftype, len(parts)]) + b''.join(struct.pack('>I', len(p)) for p in parts) + b''.join(parts)


def unpack(data, table, other=None):
    """The checks of C10 4.2, before any body is read. Returns (type, parts)."""
    if len(data) < 2:
        raise sw.Refuse('bad_format')
    ftype, count = data[0], data[1]
    if ftype not in table:
        raise sw.Refuse('wrong_door' if other and ftype in other else 'bad_format')
    name, (lo, hi), limit = table[ftype]
    if not lo <= count <= hi:
        raise sw.Refuse('bad_format: part count')
    if len(data) < 2 + 4 * count:
        raise sw.Refuse('bad_format: short header')
    lens = [struct.unpack('>I', data[2 + 4 * i:6 + 4 * i])[0] for i in range(count)]
    if any(n == 0 for n in lens):
        raise sw.Refuse('bad_format: empty part')
    if sum(lens) > limit:
        raise sw.Refuse('too_large')
    off = 2 + 4 * count
    if len(data) != off + sum(lens):
        raise sw.Refuse('bad_format: length')
    parts = []
    for n in lens:
        parts.append(data[off:off + n])
        off += n
    return ftype, parts


def receipt_position(receipt):
    """The two fixed lines of a receipt (C10 9.3): returns (epoch, rseq) or refuses."""
    if len(receipt) > 16384 or not receipt.endswith(b'\n'):
        raise sw.Refuse('bad_format')
    ln = receipt.split(b'\n', 6)
    m4 = sw.re.match(rb'^epoch = (0|[1-9][0-9]{0,9})$', ln[3]) if len(ln) > 5 else None
    m5 = sw.re.match(rb'^rseq = (0|[1-9][0-9]{0,9})$', ln[4]) if len(ln) > 5 else None
    if len(ln) < 6 or ln[0] != b'format = starwalk-receipt' or ln[1] != b'version = 1' or not ln[2].startswith(b'node = ') or not (m4 and m5):
        raise sw.Refuse('bad_format')
    return int(m4.group(1)), int(m5.group(1))


# ------------------------------------------------------------------ the example documents
def seed_of(label):
    return hashlib.sha256(label).digest()


def user_of(app):
    return 'swa-' + hashlib.sha256(app.encode()).hexdigest()[:16]


report_seed = seed_of(b'starwalk-example-report-key')
REPORT_PUB = authorized_line(pubkey_blob_ed25519(secret_to_public(report_seed)))
APP1_REPORT = rd('wire', 'allowed_signers_node').decode().split()[-2:]
APP1_REPORT = ' '.join(APP1_REPORT)
APP3_TLS = [l.split(' = ', 1)[1] for l in rd('api', 'enrol').decode().splitlines() if l.startswith('public_key = ')][0]
POLICY_DIGEST = dg(rd('policy'))
OPEN_DIGEST = dg(b'the second deploy of shop, example bytes')

docs = {}
docs['hcall-decide'] = b'format = starwalk-hcall\nversion = 1\nkind = intent\n'
docs['hcall-logs'] = b'format = starwalk-hcall\nversion = 1\nid = 3q8d5n1w7r2t4y6b9c0e2f4g6h\napp = shop\nlines = 3\nsince = 1797603400\n'
docs['hcall-position'] = b'format = starwalk-hcall\nversion = 1\nepoch = 1797599000\nrseq = 2\n'
docs['hcall-report'] = b'format = starwalk-hcall\nversion = 1\ncert_expires = 1800195000\n'
docs['icall-init'] = b'format = starwalk-icall\nversion = 1\norg = example-org\naddress = 10.0.0.5\n'
docs['icall-person'] = b'format = starwalk-icall\nversion = 1\nname = admin-ops\n'
docs['icall-node'] = ('format = starwalk-icall\nversion = 1\nnode = app-3\npublic_key = %s\n' % APP3_TLS).encode()
docs['icall-revoke'] = b'format = starwalk-icall\nversion = 1\nserial = 3c7e9a1f5b2d48e0a6c1d9f4b7e2a053\nkind = person\nwho = admin-old\nreason = revoked\n'
docs['icall-export'] = b'format = starwalk-icall\nversion = 1\nreason = seal\n'
PERSON_DIGEST = [l.split(' = ', 1)[1] for l in rd('api', 'challenge').decode().splitlines() if l.startswith('cert = ')][0]
docs['icall-issued'] = ('format = starwalk-icall\nversion = 1\nserial = 5c1e7b4d0a93f2e86d1b3c5a7f409a02\ndigest = %s\npassphrase = lantern-copper-meadow-quartz-harbor\n' % PERSON_DIGEST).encode()
docs['nodestate'] = ('''format = starwalk-nodestate
version = 1
node = app-1
epoch = 1797599000
seq = 1600
bundle_version = 7
bundle_digest = %s
created = 1797599000

[app blog]
environment = staging
generation = 9
user = %s
removed = 1797600100

[app shop]
environment = production
generation = 43
port = 20000
user = %s
open_id = 4m3k5p7r9t2v4x6z1a3c5e7g9j
open_digest = %s
open_action = deploy

[seen 4m3k5p7r9t2v4x6z1a3c5e7g9j]
expires = 1797607900

[seen 7k2f9qxm4a8b6c3d5e1g0h2j4n]
expires = 1797607010
''' % (POLICY_DIGEST, user_of('blog'), user_of('shop'), OPEN_DIGEST)).encode()
docs['nodekey'] = ('format = starwalk-nodekey\nversion = 1\npublic = %s\nseed = %s\n' % (REPORT_PUB, report_seed.hex())).encode()
docs['issuerstate'] = b'format = starwalk-issuerstate\nversion = 1\norg = example-org\naddress = 10.0.0.5\ncreated = 1797603000\n'
docs['noderecord'] = ('format = starwalk-noderecord\nversion = 1\nnode = app-1\nreport_key = %s\nstate = active\nenrolled = 1797599000\nby = admin-ops\nchanged = 1797599000\n'
                      % APP1_REPORT).encode()
docs['nodeserials'] = (b'format = starwalk-nodeserials\nversion = 1\nnode = app-2\nserial = 9d4b1e7a0c3f52b8e6a1d7c4f0b93a2e\nissued = 1797500000\n'
                       b'previous = 5c1e7b4d0a93f2e86d1b3c5a7f409a02\nprevious_issued = 1793700000\n')
docs['icall-revoke-node'] = b'format = starwalk-icall\nversion = 1\nkind = node\nwho = app-2\nreason = revoked\n'
SCHEMA = {'hcall': HCALL, 'icall': ICALL, 'nodestate': NODESTATE, 'nodekey': NODEKEY, 'issuerstate': ISSUERSTATE, 'noderecord': NODERECORD,
          'nodeserials': NODESERIALS}
for name, raw in docs.items():
    sw.check(raw, SCHEMA[name.split('-')[0]])
nodestate_rules(docs['nodestate'])
nodeserials_rules(docs['nodeserials'])
print('every example document is canonical under the reference parser:', ', '.join(docs))

# the calls meet the rules of their verbs
check_call(docs['hcall-decide'], HCALL, HRULES, 'decide')
check_call(docs['hcall-logs'], HCALL, HRULES, 'logs')
check_call(docs['hcall-position'], HCALL, HRULES, 'receipts')
check_call(docs['hcall-report'], HCALL, HRULES, 'report')
for nm, op in (('init', 'init'), ('person', 'issue-person'), ('node', 'issue-node'), ('revoke', 'revoke'), ('revoke-node', 'revoke'), ('export', 'export-keys')):
    check_call(docs['icall-' + nm], ICALL, IRULES, op)
check_answer(docs['icall-issued'], ICALL, IANSWER, 'issue-person')
check_answer(docs['hcall-position'], HCALL, HANSWER, 'receipts')
print('every example call meets the rules of its verb, and the two example answers meet theirs')


def refused(raw, schema, why, rules=None, verb=None):
    try:
        if rules:
            check_call(raw, schema, rules, verb)
        elif schema is NODESTATE:
            nodestate_rules(raw)
        elif schema is NODESERIALS:
            nodeserials_rules(raw)
        else:
            sw.check(raw, schema)
    except sw.Refuse as e:
        got = str(e).split(':')[0]
        return got
    return 'ACCEPTED'


def answer_refused(raw, schema, answers, verb):
    try:
        check_answer(raw, schema, answers, verb)
    except sw.Refuse as e:
        return str(e).split(':')[0]
    return 'ACCEPTED'


bad = []
bad.append(('hcall version 2', refused(docs['hcall-report'].replace(b'version = 1', b'version = 2'), HCALL, 0), 'bad_version'))
bad.append(('hcall report with no cert_expires', refused(b'format = starwalk-hcall\nversion = 1\n', HCALL, 0, HRULES, 'report'), 'bad_format'))
bad.append(('hcall report with an extra key', refused(docs['hcall-report'] + b'node = app-1\n', HCALL, 0, HRULES, 'report'), 'bad_format'))
bad.append(('hcall lines = 1001', refused(docs['hcall-logs'].replace(b'lines = 3', b'lines = 1001'), HCALL, 0), 'bad_format'))
bad.append(('hcall leading zero', refused(docs['hcall-report'].replace(b'= 18', b'= 018'), HCALL, 0), 'bad_format'))
bad.append(('icall version 2', refused(docs['icall-person'].replace(b'version = 1', b'version = 2'), ICALL, 0), 'bad_version'))
bad.append(('icall person with no name', refused(b'format = starwalk-icall\nversion = 1\n', ICALL, 0, IRULES, 'issue-person'), 'bad_format'))
bad.append(('icall export with reason lost', refused(docs['icall-export'].replace(b'seal', b'lost'), ICALL, 0, IRULES, 'export-keys'), 'bad_format'))
bad.append(('icall passphrase of 201 characters', refused(docs['icall-issued'].replace(b'lantern-copper-meadow-quartz-harbor', b'a' * 201), ICALL, 0), 'bad_format'))
bad.append(('icall answer to issue-person without digest',
            answer_refused(docs['icall-issued'].replace(('digest = %s\n' % PERSON_DIGEST).encode(), b''), ICALL, IANSWER, 'issue-person'), 'bad_format'))
bad.append(('icall with the old key expires', refused(docs['icall-person'] + b'expires = 1829139000\n', ICALL, 0), 'bad_format'))
bad.append(('icall digest that is not a digest', refused(docs['icall-issued'].replace(b'sha256:', b'sha1:'), ICALL, 0), 'bad_format'))
bad.append(('nodestate version 2', refused(docs['nodestate'].replace(b'version = 1', b'version = 2'), NODESTATE, 0), 'bad_version'))
bad.append(('nodestate with no epoch', refused(docs['nodestate'].replace(b'epoch = 1797599000\n', b'', 1), NODESTATE, 0), 'bad_format'))
bad.append(('nodestate generation over 4294967295', refused(docs['nodestate'].replace(b'generation = 43', b'generation = 4294967296'), NODESTATE, 0), 'bad_format'))
bad.append(('nodestate open_id without open_digest', refused(docs['nodestate'].replace(('open_digest = %s\n' % OPEN_DIGEST).encode(), b''), NODESTATE, 0), 'bad_format'))
bad.append(('nodestate seen sections out of order', refused(docs['nodestate'].replace(b'4m3k5p7r9t2v4x6z1a3c5e7g9j]', b'9m3k5p7r9t2v4x6z1a3c5e7g9j]'), NODESTATE, 0), 'bad_format'))
bad.append(('nodestate removed app that has a port', refused(docs['nodestate'].replace(b'removed = 1797600100', b'port = 20001\nremoved = 1797600100'), NODESTATE, 0), 'bad_format'))
bad.append(('nodekey seed of 63 characters', refused(docs['nodekey'].replace(report_seed.hex().encode(), report_seed.hex()[:-1].encode()), NODEKEY, 0), 'bad_format'))
bad.append(('nodekey version 2', refused(docs['nodekey'].replace(b'version = 1', b'version = 2'), NODEKEY, 0), 'bad_version'))
bad.append(('issuerstate with no address', refused(docs['issuerstate'].replace(b'address = 10.0.0.5\n', b''), ISSUERSTATE, 0), 'bad_format'))
bad.append(('noderecord state = paused', refused(docs['noderecord'].replace(b'state = active', b'state = paused'), NODERECORD, 0), 'bad_format'))
bad.append(('noderecord with a hardware key', refused(docs['noderecord'].replace(b'ssh-ed25519 ', b'sk-ssh-ed25519@openssh.com ', 1), NODERECORD, 0), 'bad_format'))
bad.append(('icall revoke of a node with a serial', refused(b'format = starwalk-icall\nversion = 1\nserial = 9d4b1e7a0c3f52b8e6a1d7c4f0b93a2e\nkind = node\nwho = app-2\nreason = revoked\n', ICALL, 0, IRULES, 'revoke'), 'bad_format'))
bad.append(('icall revoke of a person with no serial', refused(b'format = starwalk-icall\nversion = 1\nkind = person\nwho = admin-old\nreason = revoked\n', ICALL, 0, IRULES, 'revoke'), 'bad_format'))
bad.append(('nodeserials previous with no previous_issued', refused(docs['nodeserials'].replace(b'previous_issued = 1793700000\n', b''), NODESERIALS, 0), 'bad_format'))
bad.append(('nodeserials previous equal to serial', refused(docs['nodeserials'].replace(b'previous = 5c1e7b4d0a93f2e86d1b3c5a7f409a02', b'previous = 9d4b1e7a0c3f52b8e6a1d7c4f0b93a2e'), NODESERIALS, 0), 'bad_format'))
for what, got, want in bad:
    print('%-44s -> %-12s %s' % (what, got, 'ok' if got == want else 'WRONG, wanted ' + want))
    assert got == want

# the largest state document fits the line limit of C1 (200 app records, 4 of them open, 250 seen ids)
big = ['format = starwalk-nodestate', 'version = 1', 'node = app-1', 'epoch = 1797599000', 'seq = 1600', 'bundle_version = 7', 'bundle_digest = ' + POLICY_DIGEST,
       'quarantine_until = 1797603000', 'created = 1797599000']
for i in range(200):
    nm = 'app-%03d' % i
    big += ['', '[app %s]' % nm, 'environment = production', 'generation = 4294967295', 'port = %d' % (20000 + i), 'user = ' + user_of(nm)]
    if i < 4:
        big += ['open_id = 4m3k5p7r9t2v4x6z1a3c5e7g9j', 'open_digest = ' + OPEN_DIGEST, 'open_action = deploy']
for i in range(250):
    big += ['', '[seen %s]' % ('4' + ('%025x' % i).replace('a', 'q').replace('b', 'r').replace('c', 's').replace('d', 't').replace('e', 'v').replace('f', 'w')), 'expires = 1797607900']
bigraw = ('\n'.join(big) + '\n').encode()
nodestate_rules(bigraw)
print('largest state document: %d lines, %d bytes (the limit is 2048 lines)' % (bigraw.count(b'\n'), len(bigraw)))
assert bigraw.count(b'\n') <= 2048

# ------------------------------------------------------------------ the frames
args_empty = b'format = starwalk-hcall\nversion = 1\n'
report, report_sig = rd('wire', 'report'), rd('wire', 'report.sig')
r1, r1sig, r2, r2sig = rd('wire', 'receipt1'), rd('wire', 'receipt1.sig'), rd('wire', 'receipt2'), rd('wire', 'receipt2.sig')
f_report = pack(0x04, [docs['hcall-report']])
f_ok = pack(0x80, [args_empty, report, report_sig])
f_busy = pack(0x81, [b'format = starwalk-error\nversion = 1\ncode = busy\n'])
f_accepted = pack(0x80, [args_empty])
journal = pack(0x21, [r1, r1sig]) + pack(0x21, [r2, r2sig])
assert unpack(f_report, FRAME_AGENT)[0] == 0x04
assert unpack(f_ok, FRAME_ANSWER)[0] == 0x80 and unpack(f_busy, FRAME_ANSWER)[0] == 0x81
assert receipt_position(r2) == (1797599000, 2) and receipt_position(r1) == (1797599000, 1)
print('frame-report.bin   %4d bytes: %s' % (len(f_report), f_report.hex()))
print('frame-ok.bin       %4d bytes, header: %s' % (len(f_ok), f_ok[:2 + 12].hex()))
print('frame-busy.bin     %4d bytes: %s' % (len(f_busy), f_busy.hex()))
print('frame-accepted.bin %4d bytes: %s' % (len(f_accepted), f_accepted.hex()))
print('journal.bin        %4d bytes, first record header: %s, second: %s' % (len(journal), journal[:2 + 8].hex(), journal[2 + 8 + len(r1) + len(r1sig):][:10].hex()))
print('receipt 2 lines 4 and 5 read by position: epoch %d, rseq %d' % receipt_position(r2))

refusals = [
    ('report on the root door', f_report, FRAME_ROOT, FRAME_AGENT, 'wrong_door'),
    ('key on the agent door', pack(0x15, [args_empty]), FRAME_AGENT, FRAME_ROOT, 'wrong_door'),
    ('unknown type', bytes([0x09, 1]) + struct.pack('>I', 5) + b'x' * 5, FRAME_AGENT, FRAME_ROOT, 'bad_format'),
    ('no parts', bytes([0x04, 0]), FRAME_AGENT, FRAME_ROOT, 'bad_format'),
    ('33 parts in an answer', pack(0x80, [b'x'] * 33), FRAME_ANSWER, None, 'bad_format'),
    ('a zero length part', bytes([0x04, 1]) + struct.pack('>I', 0), FRAME_AGENT, FRAME_ROOT, 'bad_format'),
    ('find over its limit', pack(0x02, [b'x' * 2049]), FRAME_AGENT, FRAME_ROOT, 'too_large'),
    ('decide with 2 parts', pack(0x01, [b'x', b'y']), FRAME_AGENT, FRAME_ROOT, 'bad_format'),
    ('a trailing byte', f_report + b'x', FRAME_AGENT, FRAME_ROOT, 'bad_format'),
    ('a short body', f_report[:-1], FRAME_AGENT, FRAME_ROOT, 'bad_format'),
]
for what, data, table, other, want in refusals:
    try:
        unpack(data, table, other)
        got = 'ACCEPTED'
    except sw.Refuse as e:
        got = str(e).split(':')[0]
    print('%-44s -> %-12s %s' % (what, got, 'ok' if got == want else 'WRONG, wanted ' + want))
    assert got == want
for what, who, op, want in (('swh-agent asks revoke', 'swh-agent', 'revoke', False), ('swh-web asks issue-node', 'swh-web', 'issue-node', True),
                            ('swh-web asks export-keys', 'swh-web', 'export-keys', False), ('root asks init', 'root', 'init', False)):
    got = any(issuer_allowed(s, who, op) for s in IALLOW)
    print('%-44s -> %s' % (what, 'allowed' if got else 'refused'))
    assert got == want

# ------------------------------------------------------------------ mutation tests
rnd = random.Random(1219)
acc = ref = 0
for name, raw in docs.items():
    schema = SCHEMA[name.split('-')[0]]
    for _ in range(1500):
        b = bytearray(raw)
        for _ in range(rnd.randint(1, 3)):
            if not b:
                break
            op = rnd.choice(['flip', 'ins', 'del', 'dup', 'swap', 'crlf'])
            i = rnd.randrange(len(b))
            if op == 'flip':
                b[i] = rnd.choice(b'abcxyz019 =[]\n\t\r,:/@*')
            elif op == 'ins':
                b.insert(i, rnd.choice(b' \n=ab1[]\t'))
            elif op == 'del':
                del b[i]
            elif op == 'dup':
                ls = bytes(b).split(b'\n')
                k = rnd.randrange(len(ls))
                ls.insert(k, ls[k])
                b = bytearray(b'\n'.join(ls))
            elif op == 'swap':
                ls = bytes(b).split(b'\n')
                if len(ls) > 3:
                    k = rnd.randrange(len(ls) - 1)
                    ls[k], ls[k + 1] = ls[k + 1], ls[k]
                b = bytearray(b'\n'.join(ls))
            else:
                b = bytearray(bytes(b).replace(b'\n', b'\r\n', 1))
        try:
            d = sw.parse(bytes(b), schema)
        except sw.Refuse:
            ref += 1
            continue
        acc += 1
        assert sw.write(d, schema) == bytes(b)
facc = fref = 0
for base, table in ((f_report, FRAME_AGENT), (f_ok, FRAME_ANSWER), (f_busy, FRAME_ANSWER), (journal[:2 + 8 + len(r1) + len(r1sig)], {0x21: ('RECEIPT', (2, 2), 20480)})):
    for _ in range(3000):
        b = bytearray(base)
        for _ in range(rnd.randint(1, 3)):
            if not b:
                break
            op = rnd.choice(['flip', 'ins', 'del', 'trunc'])
            i = rnd.randrange(len(b))
            if op == 'flip':
                b[i] = rnd.randrange(256)
            elif op == 'ins':
                b.insert(i, rnd.randrange(256))
            elif op == 'del':
                del b[i]
            else:
                b = b[:i + 1]
        try:
            ft, parts = unpack(bytes(b), table)
        except sw.Refuse:
            fref += 1
            continue
        facc += 1
        assert pack(ft, parts) == bytes(b)
print('document mutations: %d refused, %d accepted, all accepted canonical' % (ref, acc))
print('frame mutations   : %d refused, %d accepted, all accepted re-pack to the same bytes' % (fref, facc))

# ------------------------------------------------------------------ write the files that go into the repo
for name, raw in docs.items():
    open(os.path.join(OUT, name), 'wb').write(raw)
for name, raw in (('frame-report.bin', f_report), ('frame-ok.bin', f_ok), ('frame-busy.bin', f_busy), ('frame-accepted.bin', f_accepted), ('journal.bin', journal)):
    open(os.path.join(OUT, name), 'wb').write(raw)
print('wrote %d files to docs/contracts/examples/internal/' % (len(docs) + 5))
print('digest in icall-issued:', PERSON_DIGEST)
print('sizes:', ', '.join('%s %d' % (n, len(r)) for n, r in docs.items()))
print('users:', 'shop', user_of('shop'), 'blog', user_of('blog'))
