"""Batch C: reference schemas and worked examples for C7, C8 and C9. Throwaway, never part of the repo."""
import base64
import hashlib
import json
import os
import random
import subprocess

import swtext as sw
from swvec import *

HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)
OUTA = os.path.join(HERE, 'api')
OUTI = os.path.join(HERE, 'install')
os.makedirs(OUTA, exist_ok=True)
os.makedirs(OUTI, exist_ok=True)


def S(fmt, top, sections=None):
    return {'format': fmt, 'versions': {1}, 'top': top, 'sections': sections or []}


DENYLIST = S('starwalk-denylist', [('updated', 'time', True)],
             [('serial', True, [('kind', 'enum:person,node', True), ('who', 'name', True), ('time', 'time', True), ('reason', 'enum:revoked,replaced,lost,left,recovered', True)])])
CONFIG = S('starwalk-config', [('org', 'text', True), ('address', 'host', True), ('people_port', 'port', True), ('agent_port', 'port', True),
                               ('mode', 'enum:single,separate', True), ('node', 'name', False), ('software_keys', 'bool', True), ('created', 'time', True)])
CHALLENGE = S('starwalk-challenge', [('person', 'name', True), ('nonce', 'id', True), ('time', 'time', True), ('cert', 'digest', True)])
SESSION = S('starwalk-session', [('person', 'name', True), ('token', 'id', True), ('expires', 'time', True)])
PROPOSALS = S('starwalk-proposals', [('time', 'time', True)],
              [('proposal', True, [('id', 'id', True), ('node', 'name', True), ('app', 'name', True), ('environment', 'name', True), ('action', 'name', True),
                                   ('proposer', 'name', True), ('created', 'time', True), ('expires', 'time', True), ('digest', 'digest', True), ('signatures', 'uint', True)])])
ERROR = S('starwalk-error', [('code', 'code', True), ('retry', 'uint', False)])
ENROL = S('starwalk-enrol', [('node', 'name', True), ('public_key', 'pubkey_sw', True), ('report_key', 'pubkey_sw', True), ('time', 'time', True)])
NODECONF = S('starwalk-nodeconf', [('node', 'name', True), ('horizon', 'host', True), ('agent_port', 'port', True)])
KEYS = S('starwalk-keys', [('person', 'name', True), ('key_1', 'pubkey', True), ('key_2', 'pubkey', False), ('key_3', 'pubkey', False), ('key_4', 'pubkey', False)])
PERSON = S('starwalk-person', [('name', 'name', True), ('role', 'enum:admin,operator,viewer,auditor', True), ('hash', 'text', True), ('serial', 'name', True), ('key_1', 'pubkey', False), ('created', 'time', True)])
SCHEMAS = {'person': PERSON, 'denylist': DENYLIST, 'config': CONFIG, 'challenge': CHALLENGE, 'session': SESSION, 'proposals': PROPOSALS, 'error': ERROR,
           'enrol': ENROL, 'nodeconf': NODECONF, 'keys': KEYS}

lines = json.load(open('lines.json'))      # the software stand-in keys of batch A
SEEDS = {'admin-lead': bytes.fromhex('11' * 31 + '01'), 'admin-dev': bytes.fromhex('22' * 31 + '02'), 'admin-ops': bytes.fromhex('33' * 31 + '03')}
for k in ('enrol_tls', 'enrol_report'):
    if not os.path.exists(k):
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', '', '-f', k], check=True)
TLSK = ' '.join(open('enrol_tls.pub').read().split()[:2])
REPK = ' '.join(open('enrol_report.pub').read().split()[:2])


def dg(b):
    return 'sha256:' + hashlib.sha256(b).hexdigest()


# the person certificate of C7 as DER, for the challenge's `cert`
pem = open('SCRATCH/c7-pki/person.pem').read()
der = base64.b64decode(''.join(l for l in pem.splitlines() if not l.startswith('-----')))
CERT_DIGEST = dg(der)
intent = open('ex_intent', 'rb').read()

docs = {}
docs['challenge'] = f"""format = starwalk-challenge
version = 1
person = admin-ops
nonce = 5h1c8e3z7p0w2d4r6t9y1a3b5c
time = 1797603800
cert = {CERT_DIGEST}
""".encode()
docs['session'] = b"""format = starwalk-session
version = 1
person = admin-ops
token = 2m9x4k7c1v8b3n6q0r5s9t2w4y
expires = 1797607400
"""
docs['proposals'] = f"""format = starwalk-proposals
version = 1
time = 1797603450

[proposal 7k2f9qxm]
id = 7k2f9qxm4a8b6c3d5e1g0h2j4n
node = app-1
app = shop
environment = production
action = deploy
proposer = admin-dev
created = 1797603410
expires = 1797607010
digest = {dg(intent)}
signatures = 1
""".encode()
docs['error'] = b"""format = starwalk-error
version = 1
code = rate
retry = 60
"""
docs['enrol'] = f"""format = starwalk-enrol
version = 1
node = app-3
public_key = {TLSK}
report_key = {REPK}
time = 1797604000
""".encode()
docs['nodeconf'] = b"""format = starwalk-nodeconf
version = 1
node = app-3
horizon = 10.0.0.5
agent_port = 9443
"""
docs['keys'] = f"""format = starwalk-keys
version = 1
person = admin-ops
key_1 = {lines['admin-ops']}
""".encode()
_r = random.Random(1218)
def _b64(n):
    return base64.b64encode(bytes(_r.randrange(256) for _ in range(n))).decode().rstrip('=')
docs['person'] = f"""format = starwalk-person
version = 1
name = admin-ops
role = admin
hash = $argon2id$v=19$m=65536,t=3,p=1${_b64(16)}${_b64(32)}
serial = 5c1e7b4d0a93f2e86d1b3c5a7f409a02
key_1 = {lines['admin-ops']}
created = 1797603000
""".encode()
docs['denylist'] = b"""format = starwalk-denylist
version = 1
updated = 1797603000

[serial 3c7e9a1f5b2d48e0a6c1d9f4b7e2a053]
kind = person
who = admin-old
time = 1797000000
reason = revoked

[serial 9d4b1e7a0c3f52b8e6a1d7c4f0b93a2e]
kind = node
who = app-2
time = 1797500000
reason = replaced
"""
docs['config'] = b"""format = starwalk-config
version = 1
org = example-org
address = 10.0.0.5
people_port = 8443
agent_port = 9443
mode = single
node = this-machine
software_keys = no
created = 1797603000
"""
for name, raw in docs.items():
    sw.check(raw, SCHEMAS[name])
print('every example document is canonical under the reference parser:', ', '.join(docs))

# the challenge is answered with the admin's key, namespace starwalk-request, and checked by OpenSSH
sig_challenge, pubblob = make_sk_sig(SEEDS['admin-ops'], docs['challenge'], b'starwalk-request', flags=0x01, counter=21)
open('challenge', 'wb').write(docs['challenge'])
open('challenge.sig', 'wb').write(sig_challenge)
open('allowed_request', 'w').write('admin-ops namespaces="starwalk-request" %s\n' % lines['admin-ops'])
r = subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', 'allowed_request', '-I', 'admin-ops', '-n', 'starwalk-request', '-s', 'challenge.sig'], input=docs['challenge'], capture_output=True)
print('challenge answer:', r.returncode == 0, (r.stdout + r.stderr).decode().strip())
r2 = subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', 'allowed_request', '-I', 'admin-ops', '-n', 'starwalk-intent', '-s', 'challenge.sig'], input=docs['challenge'], capture_output=True)
print('same answer used as an intent signature:', r2.returncode == 0)

# the enrolment proof: signed by the node's new TLS key, namespace starwalk-csr
open('enrol', 'wb').write(docs['enrol'])
if os.path.exists('enrol.sig'):
    os.remove('enrol.sig')
subprocess.run(['ssh-keygen', '-q', '-Y', 'sign', '-f', 'enrol_tls', '-n', 'starwalk-csr', 'enrol'], check=True, capture_output=True)
open('allowed_enrol', 'w').write('app-3 namespaces="starwalk-csr" %s\n' % TLSK)
r = subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', 'allowed_enrol', '-I', 'app-3', '-n', 'starwalk-csr', '-s', 'enrol.sig'], input=docs['enrol'], capture_output=True)
print('enrol proof:', r.returncode == 0, (r.stdout + r.stderr).decode().strip())

# mutation tests
rnd = random.Random(7443)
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
            d = sw.parse(bytes(b), schema)
        except sw.Refuse:
            ref += 1
            continue
        acc += 1
        assert sw.write(d, schema) == bytes(b)
print('document mutations: %d refused, %d accepted, all accepted canonical' % (ref, acc))
print('certificate digest used in the challenge:', CERT_DIGEST)

for name in ('challenge', 'session', 'proposals', 'error', 'enrol', 'nodeconf', 'keys'):
    open(os.path.join(OUTA, name), 'wb').write(docs[name])
open(os.path.join(OUTA, 'challenge.sig'), 'wb').write(sig_challenge)
open(os.path.join(OUTA, 'enrol.sig'), 'wb').write(open('enrol.sig', 'rb').read())
open(os.path.join(OUTA, 'allowed_signers_request'), 'wb').write(open('allowed_request', 'rb').read())
open(os.path.join(OUTA, 'allowed_signers_enrol'), 'wb').write(open('allowed_enrol', 'rb').read())
for name in ('denylist', 'config'):
    open(os.path.join(OUTI, name), 'wb').write(docs[name])
open(os.path.join(OUTI, 'first-person'), 'wb').write(docs['person'])
