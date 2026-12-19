"""Batch B: reference schemas, frames, worked examples and checks. Throwaway, never part of the repo."""
import base64
import hashlib
import json
import os
import random
import struct
import subprocess

import swtext as sw
from swvec import *

HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)
OUT = os.path.join(HERE, 'wire')
os.makedirs(OUT, exist_ok=True)

# ------------------------------------------------------------------ schemas
def S(fmt, top, sections=None):
    return {'format': fmt, 'versions': {1}, 'top': top, 'sections': sections or []}

HELLO = S('starwalk-hello', [('node', 'name', True), ('agent_version', 'version', True), ('protocols', 'list(uint)', True), ('time', 'time', True),
                             ('epoch', 'uint', True), ('rseq', 'uint', True), ('stored', 'uint', True)])
WELCOME = S('starwalk-welcome', [('protocol', 'uint', True), ('time', 'time', True), ('ping', 'range:5-300', True), ('idle', 'range:15-900', True)])
BYE = S('starwalk-bye', [('code', 'code', True)])
WORK = S('starwalk-work', [('kind', 'enum:intent,bundle', True), ('id', 'id', True), ('digest', 'digest', True), ('signatures', 'range:1-8', True)])
WORKACK = S('starwalk-workack', [('id', 'id', True), ('status', 'enum:received,duplicate,refused', True), ('code', 'code', False)])
READ = S('starwalk-read', [('id', 'id', True), ('kind', 'enum:report,logs', True), ('app', 'name', False), ('lines', 'range:1-1000', False), ('since', 'time', False)])
STORED = S('starwalk-stored', [('epoch', 'uint', True), ('rseq', 'uint', True)])
CSR = S('starwalk-csr', [('node', 'name', True), ('purpose', 'enum:enrol,renew', True), ('public_key', 'pubkey_sw', True), ('time', 'time', True)])
REPORT = S('starwalk-report', [('node', 'name', True), ('epoch', 'uint', True), ('seq', 'uint', True), ('time', 'time', True), ('rseq', 'uint', True), ('rdigest', 'digest', True),
                               ('agent_version', 'version', True), ('policy_version', 'uint', True), ('policy_digest', 'digest', True),
                               ('policy_source', 'enum:bundle,local,none', True), ('state', 'enum:ok,quarantine,policy_invalid,no_policy', True),
                               ('clock_synced', 'bool', True), ('cert_expires', 'time', True), ('uptime', 'uint', True), ('os', 'text', True), ('kernel', 'text', True),
                               ('arch', 'text', True), ('runtime', 'text', True), ('cpu_percent', 'pct', True), ('memory_percent', 'pct', True), ('disk_percent', 'pct', True)],
           [('app', True, [('environment', 'name', True), ('generation', 'uint', True), ('image', 'image', True),
                           ('state', 'enum:running,starting,failed,stopped', True), ('since', 'time', True), ('restarts', 'uint', True), ('port', 'port', False)])])
RECEIPT = S('starwalk-receipt', [('node', 'name', True), ('epoch', 'uint', True), ('rseq', 'uint', True), ('prev', 'digest', True), ('time', 'time', True),
                                 ('kind', 'enum:intent,bundle,local', True), ('digest', 'digest', True), ('ref', 'id', False),
                                 ('result', 'enum:applied,refused,rolled_back,failed,installed,changed', True), ('code', 'code', True),
                                 ('policy_version', 'uint', True), ('app', 'name', False), ('generation', 'uint', False)],
            [('signature', True, [('key', 'keyfp', True), ('person', 'name', False), ('flags', 'uint', False), ('counter', 'uint', False), ('result', 'code', True)])])
LOGS = S('starwalk-logs', [('node', 'name', True), ('id', 'id', True), ('app', 'name', True), ('time', 'time', True), ('lines', 'uint', True),
                           ('bytes', 'uint', True), ('truncated', 'bool', True), ('body', 'digest', True)])
SCHEMAS = {'hello': HELLO, 'welcome': WELCOME, 'bye': BYE, 'work': WORK, 'workack': WORKACK, 'read': READ, 'stored': STORED, 'csr': CSR,
           'report': REPORT, 'receipt1': RECEIPT, 'receipt2': RECEIPT, 'logs': LOGS}

# ------------------------------------------------------------------ frames
FRAMES = {0x01: ('HELLO', 'node', (1, 1), 4096), 0x02: ('WELCOME', 'horizon', (1, 1), 4096), 0x03: ('BYE', 'either', (1, 1), 1024),
          0x04: ('PING', 'either', (0, 0), 0), 0x05: ('PONG', 'either', (0, 0), 0), 0x10: ('WORK', 'horizon', (3, 10), 262144),
          0x11: ('READ', 'horizon', (1, 1), 4096), 0x12: ('WORKACK', 'node', (1, 1), 1024), 0x20: ('REPORT', 'node', (2, 2), 524288),
          0x21: ('RECEIPT', 'node', (2, 2), 20480), 0x22: ('STORED', 'horizon', (1, 1), 1024), 0x23: ('LOGS', 'node', (3, 3), 278528),
          0x30: ('RENEW', 'node', (2, 2), 8192), 0x31: ('CERT', 'horizon', (1, 1), 8192)}


def pack(ftype, parts):
    return bytes([ftype, len(parts)]) + b''.join(struct.pack('>I', len(p)) for p in parts) + b''.join(parts)


def unpack(data, sender):
    if len(data) < 2:
        raise sw.Refuse('bad_format')
    ftype, count = data[0], data[1]
    if ftype not in FRAMES:
        raise sw.Refuse('bad_format: type')
    name, frm, (lo, hi), limit = FRAMES[ftype]
    if frm not in ('either', sender):
        raise sw.Refuse('bad_format: direction')
    if not (lo <= count <= hi):
        raise sw.Refuse('bad_format: parts')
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
    parts, o = [], off
    for n in lens:
        parts.append(data[o:o + n])
        o += n
    return ftype, parts


# ------------------------------------------------------------------ keys: real OpenSSH keys for the node
for k in ('node_report', 'node_tls'):
    if not os.path.exists(k):
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', '', '-f', k], check=True)
REPORT_KEY = open('node_report.pub').read().split()
TLS_KEY = open('node_tls.pub').read().split()
REPORT_LINE = '%s %s' % (REPORT_KEY[0], REPORT_KEY[1])
TLS_LINE = '%s %s' % (TLS_KEY[0], TLS_KEY[1])


def fp(blob):
    return 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')


def dg(b):
    return 'sha256:' + hashlib.sha256(b).hexdigest()


def sign(key, ns, data, name):
    open(name, 'wb').write(data)
    if os.path.exists(name + '.sig'):
        os.remove(name + '.sig')
    subprocess.run(['ssh-keygen', '-q', '-Y', 'sign', '-f', key, '-n', ns, name], check=True, capture_output=True)
    return open(name + '.sig', 'rb').read()


intent = open('ex_intent', 'rb').read()
policy = open('ex_policy', 'rb').read()
sig_lead = open('ex_intent.admin-lead.sig', 'rb').read()
sig_dev = open('ex_intent.admin-dev.sig', 'rb').read()
sig_owner = open('ex_policy.sig', 'rb').read()
FP = {'admin-lead': 'SHA256:YAdmHaCCmQlHO2zRx8DpIPnf1fahFM/uyujbeKqus5w', 'admin-dev': 'SHA256:dsPLrVhK3zxfg9VzmwfAenAv8vV8B7YG+VmMUoyQ9bc',
      'owner': 'SHA256:O6yycnyl9UV8ER/uPrSMDVEWxhuPpZm6/C4fgQ0Ng5c'}
ZERO = 'sha256:' + '0' * 64
EPOCH = 1797599000          # the node's journal epoch: when it was enrolled

# ------------------------------------------------------------------ the documents
docs = {}
docs['hello'] = f"""format = starwalk-hello
version = 1
node = app-1
agent_version = 0.1.0
protocols = 1
time = 1797603700
epoch = {EPOCH}
rseq = 2
stored = 1
""".encode()
docs['welcome'] = b"""format = starwalk-welcome
version = 1
protocol = 1
time = 1797603701
ping = 30
idle = 90
"""
docs['welcome'] = docs['welcome']
docs['bye'] = b"""format = starwalk-bye
version = 1
code = replaced
"""
docs['work'] = f"""format = starwalk-work
version = 1
kind = intent
id = 7k2f9qxm4a8b6c3d5e1g0h2j4n
digest = {dg(intent)}
signatures = 2
""".encode()
docs['workack'] = b"""format = starwalk-workack
version = 1
id = 7k2f9qxm4a8b6c3d5e1g0h2j4n
status = received
"""
docs['read'] = b"""format = starwalk-read
version = 1
id = 3q8d5n1w7r2t4y6b9c0e2f4g6h
kind = logs
app = shop
lines = 3
since = 1797603400
"""
docs['stored'] = f"""format = starwalk-stored
version = 1
epoch = {EPOCH}
rseq = 2
""".encode()
docs['csr'] = f"""format = starwalk-csr
version = 1
node = app-1
purpose = renew
public_key = {TLS_LINE}
time = 1797603700
""".encode()

receipt1 = f"""format = starwalk-receipt
version = 1
node = app-1
epoch = {EPOCH}
rseq = 1
prev = {ZERO}
time = 1797600000
kind = bundle
digest = {dg(policy)}
result = installed
code = ok
policy_version = 7

[signature 1]
key = {FP['owner']}
flags = 1
counter = 5
result = counted
""".encode()
sig_r1 = sign('node_report', 'starwalk-report', receipt1, 'receipt1')
receipt2 = f"""format = starwalk-receipt
version = 1
node = app-1
epoch = {EPOCH}
rseq = 2
prev = {dg(receipt1)}
time = 1797603527
kind = intent
digest = {dg(intent)}
ref = 7k2f9qxm4a8b6c3d5e1g0h2j4n
result = applied
code = ok
policy_version = 7
app = shop
generation = 42

[signature 1]
key = {FP['admin-dev']}
person = admin-dev
flags = 1
counter = 3
result = counted

[signature 2]
key = {FP['admin-lead']}
person = admin-lead
flags = 1
counter = 12
result = counted
""".encode()
sig_r2 = sign('node_report', 'starwalk-report', receipt2, 'receipt2')
docs['receipt1'], docs['receipt2'] = receipt1, receipt2
docs['report'] = f"""format = starwalk-report
version = 1
node = app-1
epoch = {EPOCH}
seq = 1520
time = 1797603600
rseq = 2
rdigest = {dg(receipt2)}
agent_version = 0.1.0
policy_version = 7
policy_digest = {dg(policy)}
policy_source = bundle
state = ok
clock_synced = yes
cert_expires = 1800195000
uptime = 1209600
os = Debian GNU/Linux 13 (trixie)
kernel = 6.12.48-amd64
arch = x86_64
runtime = Podman 5.4.0, rootless
cpu_percent = 22
memory_percent = 63
disk_percent = 38

[app shop]
environment = production
generation = 42
image = registry.example.com/shop@sha256:3f9a41c21e7b05d4aa6e90b2c7d8e1f45a6b7c8d9e0f1a2b3c4d5e6f708192a3
state = running
since = 1797603527
restarts = 0
""".encode()
logs_body = (b"2026-12-18T14:18:47Z shop listening on :8080\n"
             b"2026-12-18T14:18:49Z GET /healthz 200 1ms\n"
             b"2026-12-18T14:19:20Z GET /cart 200 14ms\n")
docs['logs'] = f"""format = starwalk-logs
version = 1
node = app-1
id = 3q8d5n1w7r2t4y6b9c0e2f4g6h
app = shop
time = 1797603620
lines = 3
bytes = {len(logs_body)}
truncated = no
body = {dg(logs_body)}
""".encode()

for name, raw in docs.items():
    sw.check(raw, SCHEMAS[name])
print('every example document is canonical under the reference parser:', ', '.join(docs))

sig_report = sign('node_report', 'starwalk-report', docs['report'], 'report')
sig_logs = sign('node_report', 'starwalk-report', docs['logs'], 'logs')
sig_csr = sign('node_tls', 'starwalk-csr', docs['csr'], 'csr')

# ------------------------------------------------------------------ verify with OpenSSH
with open('allowed_node', 'w') as f:
    f.write('app-1 namespaces="starwalk-report" %s\n' % REPORT_LINE)
with open('allowed_csr', 'w') as f:
    f.write('app-1 namespaces="starwalk-csr" %s\n' % TLS_LINE)


def ossh(allowed, ns, sigfile, data):
    r = subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', allowed, '-I', 'app-1', '-n', ns, '-s', sigfile], input=data, capture_output=True)
    return r.returncode == 0, (r.stdout + r.stderr).decode().strip()


for nm, data, sigf in (('receipt1', receipt1, 'receipt1.sig'), ('receipt2', receipt2, 'receipt2.sig'), ('report', docs['report'], 'report.sig'), ('logs', docs['logs'], 'logs.sig')):
    print(nm, ossh('allowed_node', 'starwalk-report', sigf, data))
print('csr', ossh('allowed_csr', 'starwalk-csr', 'csr.sig', docs['csr']))
print('report signature with the wrong namespace:', ossh('allowed_node', 'starwalk-intent', 'report.sig', docs['report'])[0])

# ------------------------------------------------------------------ the receipt chain, as sw would verify it
r1, r2 = sw.parse(receipt1, RECEIPT), sw.parse(receipt2, RECEIPT)
assert r1['top']['prev'] == ZERO and r2['top']['prev'] == dg(receipt1) and int(r2['top']['rseq']) == int(r1['top']['rseq']) + 1
rep = sw.parse(docs['report'], REPORT)
assert rep['top']['rdigest'] == dg(receipt2) and rep['top']['rseq'] == r2['top']['rseq']
print('chain: receipt 2 follows receipt 1, and the report points at receipt 2')

# ------------------------------------------------------------------ frames
hello_frame = pack(0x01, [docs['hello']])
work_frame = pack(0x10, [docs['work'], intent, sig_lead, sig_dev])
report_frame = pack(0x20, [docs['report'], sig_report])
print('frames:', len(hello_frame), len(work_frame), len(report_frame))
assert unpack(hello_frame, 'node') == (0x01, [docs['hello']])
assert unpack(work_frame, 'horizon')[0] == 0x10
for bad, who, why in ((hello_frame, 'horizon', 'wrong direction'), (hello_frame + b'x', 'node', 'trailing byte'), (hello_frame[:-1], 'node', 'short body'),
                      (bytes([0x01, 2]) + struct.pack('>II', 5, 5) + b'x' * 10, 'node', 'two parts for hello'), (bytes([0x01, 1]) + struct.pack('>I', 0), 'node', 'empty part'),
                      (bytes([0x09, 0]), 'node', 'unknown type'), (pack(0x01, [b'x' * 4097]), 'node', 'over the limit'), (bytes([0x04, 0]), 'node', 'ping is fine')):
    try:
        unpack(bad, who)
        print('accepted:', why)
    except sw.Refuse as e:
        print('refused :', why, '->', str(e).split(':')[0])

# work frame consistency: parts = 2 + signatures
wh = sw.parse(docs['work'], WORK)
assert len(unpack(work_frame, 'horizon')[1]) == 2 + int(wh['top']['signatures'])
assert wh['top']['digest'] == dg(intent)

# ------------------------------------------------------------------ mutation tests for documents and frames
rnd = random.Random(2119)
acc = ref = 0
for name, raw in docs.items():
    schema = SCHEMAS[name]
    for _ in range(1200):
        b = bytearray(raw)
        for _ in range(rnd.randint(1, 3)):
            op = rnd.choice(['flip', 'ins', 'del', 'dup', 'swap', 'crlf'])
            i = rnd.randrange(len(b))
            if op == 'flip': b[i] = rnd.choice(b'abcxyz019 =[]\n\t\r,:/@*')
            elif op == 'ins': b.insert(i, rnd.choice(b' \n=ab1[]\t'))
            elif op == 'del': del b[i]
            elif op == 'dup':
                ls = bytes(b).split(b'\n'); k = rnd.randrange(len(ls)); ls.insert(k, ls[k]); b = bytearray(b'\n'.join(ls))
            elif op == 'swap':
                ls = bytes(b).split(b'\n')
                if len(ls) > 3:
                    k = rnd.randrange(len(ls) - 1); ls[k], ls[k + 1] = ls[k + 1], ls[k]
                b = bytearray(b'\n'.join(ls))
            else: b = bytearray(bytes(b).replace(b'\n', b'\r\n', 1))
        try:
            doc = sw.parse(bytes(b), schema)
        except sw.Refuse:
            ref += 1
            continue
        acc += 1
        assert sw.write(doc, schema) == bytes(b)
facc = fref = 0
for base, sender in ((hello_frame, 'node'), (work_frame, 'horizon'), (report_frame, 'node')):
    for _ in range(3000):
        b = bytearray(base)
        for _ in range(rnd.randint(1, 3)):
            op = rnd.choice(['flip', 'ins', 'del', 'trunc'])
            i = rnd.randrange(len(b))
            if op == 'flip': b[i] = rnd.randrange(256)
            elif op == 'ins': b.insert(i, rnd.randrange(256))
            elif op == 'del': del b[i]
            else: b = b[:i + 1]
        try:
            ft, parts = unpack(bytes(b), sender)
        except sw.Refuse:
            fref += 1
            continue
        facc += 1
        assert pack(ft, parts) == bytes(b)
print('document mutations: %d refused, %d accepted, all accepted canonical' % (ref, acc))
print('frame mutations   : %d refused, %d accepted, all accepted re-pack to the same bytes' % (fref, facc))

# ------------------------------------------------------------------ write the files that go into the repo
def put(name, data):
    open(os.path.join(OUT, name), 'wb').write(data)

for name, raw in docs.items():
    put(name, raw)
put('logs.body', logs_body)
put('receipt1.sig', sig_r1)
put('receipt2.sig', sig_r2)
put('report.sig', sig_report)
put('logs.sig', sig_logs)
put('csr.sig', sig_csr)
put('allowed_signers_node', open('allowed_node', 'rb').read())
put('allowed_signers_csr', open('allowed_csr', 'rb').read())
put('frame-hello.bin', hello_frame)
put('frame-work.bin', work_frame)
json.dump({'report_fp': fp(base64.b64decode(REPORT_KEY[1])), 'tls_fp': fp(base64.b64decode(TLS_KEY[1])),
           'receipt1': dg(receipt1), 'receipt2': dg(receipt2), 'report': dg(docs['report']), 'hello_hex': hello_frame[:6].hex(),
           'work_header_hex': work_frame[:2 + 4 * 4].hex(), 'work_parts': [len(docs['work']), len(intent), len(sig_lead), len(sig_dev)]},
          open('batchb.json', 'w'), indent=1)
print(open('batchb.json').read())
