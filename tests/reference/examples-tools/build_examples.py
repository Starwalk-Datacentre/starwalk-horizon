import base64
import hashlib
import json
import os
import random
import subprocess
import sys

from swvec import *
import swtext as sw

HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)

# throwaway software authenticator seeds. Only the public halves and the signatures are kept in the repo.
SEEDS = {
    'admin-lead': bytes.fromhex('11' * 31 + '01'),
    'admin-dev': bytes.fromhex('22' * 31 + '02'),
    'admin-ops': bytes.fromhex('33' * 31 + '03'),
    'owner': bytes.fromhex('44' * 31 + '04'),
}
PUB = {n: pubkey_blob_sk(secret_to_public(s)) for n, s in SEEDS.items()}
LINE = {n: authorized_line(b) for n, b in PUB.items()}


def fp(blob):
    return 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')


policy = f"""format = starwalk-policy
version = 1
policy_version = 7
applies_to = app-1
max_validity = 3600
registries = registry.example.com
memory_mb_per_app = 512
cpu_millis_per_app = 2000
apps_max = 20
power_config = no
power_self_update = no
power_software_keys = no

[environment production]
signers = 2

[environment staging]
signers = 1

[app shop]
environment = production

[signer admin-dev]
key_1 = {LINE['admin-dev']}
apps = shop
actions = deploy,remove

[signer admin-lead]
key_1 = {LINE['admin-lead']}
apps = *
actions = deploy,remove

[signer admin-ops]
key_1 = {LINE['admin-ops']}
apps = *
actions = deploy,remove
""".encode()

created = 1797603410
intent = f"""format = starwalk-intent
version = 1
id = 7k2f9qxm4a8b6c3d5e1g0h2j4n
node = app-1
app = shop
environment = production
generation = 42
created = {created}
expires = {created + 3600}
proposer = admin-dev
action = deploy
reason = Release 2026.12.3: checkout fix
image = registry.example.com/shop@sha256:3f9a41c21e7b05d4aa6e90b2c7d8e1f45a6b7c8d9e0f1a2b3c4d5e6f708192a3
port = 8080
health = http:/healthz
health_wait = 30
memory_mb = 256
""".encode()

owner_file = f"""format = starwalk-owner
version = 1
required = 1
key_1 = {LINE['owner']}
""".encode()

for name, raw, schema in (('policy', policy, sw.POLICY), ('intent', intent, sw.INTENT), ('owner', owner_file, sw.OWNER)):
    sw.check(raw, schema)
    open('ex_' + name, 'wb').write(raw)
print('all three examples are canonical under the reference parser')

sig_lead, _ = make_sk_sig(SEEDS['admin-lead'], intent, b'starwalk-intent', flags=0x01, counter=12)
sig_dev, _ = make_sk_sig(SEEDS['admin-dev'], intent, b'starwalk-intent', flags=0x01, counter=3)
sig_owner, _ = make_sk_sig(SEEDS['owner'], policy, b'starwalk-policy', flags=0x01, counter=5)
open('ex_intent.admin-lead.sig', 'wb').write(sig_lead)
open('ex_intent.admin-dev.sig', 'wb').write(sig_dev)
open('ex_policy.sig', 'wb').write(sig_owner)

with open('ex_allowed_intent', 'w') as f:
    for n in ('admin-dev', 'admin-lead', 'admin-ops'):
        f.write('%s namespaces="starwalk-intent" %s\n' % (n, LINE[n]))
with open('ex_allowed_owner', 'w') as f:
    f.write('owner namespaces="starwalk-policy" %s\n' % LINE['owner'])


def ssh_verify(allowed, who, ns, sigfile, data):
    r = subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', allowed, '-I', who, '-n', ns, '-s', sigfile], input=data, capture_output=True)
    return r.returncode == 0, (r.stdout + r.stderr).decode().strip()


for who in ('admin-lead', 'admin-dev'):
    print(ssh_verify('ex_allowed_intent', who, 'starwalk-intent', 'ex_intent.%s.sig' % who, intent))
print(ssh_verify('ex_allowed_owner', 'owner', 'starwalk-policy', 'ex_policy.sig', policy))
print('wrong namespace ->', ssh_verify('ex_allowed_owner', 'owner', 'starwalk-intent', 'ex_policy.sig', policy)[0])
print('intent digest   :', hashlib.sha256(intent).hexdigest(), len(intent), 'bytes')
print('policy digest   :', hashlib.sha256(policy).hexdigest(), len(policy), 'bytes')
print('key fingerprints:', {n: fp(b) for n, b in PUB.items()})
print('short digest    :', hashlib.sha256(intent).hexdigest()[:6] + '...' + hashlib.sha256(intent).hexdigest()[-4:])

# my reader agrees with OpenSSH on all three
keys_i = {PUB['admin-lead'], PUB['admin-dev'], PUB['admin-ops']}
assert verify_sshsig(sig_lead, intent, b'starwalk-intent', keys_i, 1)[0]
assert verify_sshsig(sig_dev, intent, b'starwalk-intent', keys_i, 1)[0]
assert verify_sshsig(sig_owner, policy, b'starwalk-policy', {PUB['owner']}, 1)[0]
assert not verify_sshsig(sig_dev, intent, b'starwalk-policy', keys_i, 1)[0]
assert not verify_sshsig(sig_dev, intent + b'x', b'starwalk-intent', keys_i, 1)[0]
# a signature with the touch flag cleared must be refused when touch is required
nt, _ = make_sk_sig(SEEDS['admin-dev'], intent, b'starwalk-intent', flags=0x00, counter=4)
assert not verify_sshsig(nt, intent, b'starwalk-intent', keys_i, 1)[0]
assert verify_sshsig(nt, intent, b'starwalk-intent', keys_i, 0)[0]
print('reader checks: ok')

# mutation test: whatever the parser accepts must round trip to the same bytes
rnd = random.Random(8032)
accepted = rejected = 0
for base, schema in ((intent, sw.INTENT), (policy, sw.POLICY), (owner_file, sw.OWNER)):
    for _ in range(4000):
        b = bytearray(base)
        for _ in range(rnd.randint(1, 3)):
            op = rnd.choice(['flip', 'ins', 'del', 'dup', 'swap', 'space', 'crlf'])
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
            elif op == 'space':
                b[i:i] = b' '
            else:
                b = bytearray(bytes(b).replace(b'\n', b'\r\n', 1))
        try:
            doc = sw.parse(bytes(b), schema)
        except sw.Refuse:
            rejected += 1
            continue
        accepted += 1
        assert sw.write(doc, schema) == bytes(b), 'accepted but not canonical: %r' % bytes(b)[:200]
print('mutations: %d refused, %d accepted, every accepted one is canonical' % (rejected, accepted))
json.dump({n: LINE[n] for n in LINE}, open('lines.json', 'w'))
