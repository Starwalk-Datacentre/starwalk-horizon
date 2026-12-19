"""Throwaway reference parser and writer for "StarWalk text" version 1. Never part of the repo.

It exists to check the rules in docs/contracts/conventions.md: every accepted document must be
exactly what the canonical writer would produce, so there is one way to write each document.
"""
import base64
import re
import struct

LF = b'\n'
KEY = re.compile(r'^[a-z][a-z0-9_]{0,31}$')
KINDS = {}

T = {}


def typ(name):
    def deco(fn):
        T[name] = fn
        return fn
    return deco


def rx(pattern, maxlen=1024):
    r = re.compile('^(?:%s)$' % pattern)
    return lambda v: len(v) <= maxlen and bool(r.match(v))


NAME = r'[a-z0-9][a-z0-9-]{0,39}'
T['name'] = rx(NAME)
T['id'] = rx(r'[0-7][0-9a-hjkmnp-tv-z]{25}')
T['digest'] = rx(r'sha256:[0-9a-f]{64}')
T['bool'] = rx(r'yes|no')
T['format'] = rx(r'starwalk-[a-z]{3,20}')
T['keyfp'] = rx(r'SHA256:[A-Za-z0-9+/]{43}')
T['health'] = rx(r'tcp|http:/[A-Za-z0-9._~/-]{0,127}')
T['registry'] = rx(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?', 255)
T['image'] = rx(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?/[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*@sha256:[0-9a-f]{64}', 255)


def t_uint(v):
    return bool(re.match(r'^(?:0|[1-9][0-9]{0,9})$', v)) and int(v) <= 4294967295


def t_time(v):
    return bool(re.match(r'^[1-9][0-9]{0,10}$', v))


def t_port(v):
    return t_uint(v) and 1 <= int(v) <= 65535


def t_text(v):
    return 1 <= len(v) <= 200 and all(0x20 <= ord(c) <= 0x7e for c in v) and v == v.strip(' ')


def t_pubkey(v):
    m = re.match(r'^(ssh-ed25519|sk-ssh-ed25519@openssh\.com) ([A-Za-z0-9+/]+={0,2})$', v)
    if not m or len(v) > 400:
        return False
    try:
        blob = base64.b64decode(m.group(2), validate=True)
    except Exception:
        return False
    if base64.b64encode(blob).decode() != m.group(2):
        return False
    try:
        n = struct.unpack('>I', blob[:4])[0]
        kt = blob[4:4 + n].decode()
        if kt != m.group(1):
            return False
        o = 4 + n
        n2 = struct.unpack('>I', blob[o:o + 4])[0]
        if n2 != 32:
            return False
        o += 4 + n2
        if kt == 'ssh-ed25519':
            return o == len(blob)
        n3 = struct.unpack('>I', blob[o:o + 4])[0]
        return 1 <= n3 <= 64 and o + 4 + n3 == len(blob)
    except Exception:
        return False


T['uint'] = t_uint
T['time'] = t_time
T['port'] = t_port
T['text'] = t_text
T['pubkey'] = t_pubkey


def lst(item, star=False, maxitems=64):
    def check(v):
        if star and v == '*':
            return True
        parts = v.split(',')
        if not (1 <= len(parts) <= maxitems) or parts != sorted(set(parts)):
            return False
        return all(typecheck(item, x) for x in parts)
    return check


T['list(name)'] = lst('name')
T['list(name)*'] = lst('name', True)
T['list(registry)'] = lst('registry')
T['list(action)'] = lst('name')
T['list(action)*'] = lst('name', True)


def t_host(v):
    if len(v) > 253:
        return False
    m = re.match(r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$', v)
    if m:
        return all(str(int(g)) == g and int(g) <= 255 for g in m.groups())
    return bool(re.match(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$', v))


T['host'] = t_host
T['code'] = rx(r'[a-z][a-z_]{0,31}')
T['serial'] = rx(r'[0-9a-f]{32}')
T['version'] = rx(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}')
T['list(uint)'] = lambda v: (lambda parts: 1 <= len(parts) <= 64 and parts == sorted(set(parts), key=lambda x: (len(x), x)) and all(t_uint(x) for x in parts))(v.split(','))


def t_pubkey_sw(v):
    return v.startswith('ssh-ed25519 ') and t_pubkey(v)


T['pubkey_sw'] = t_pubkey_sw


def typecheck(ty, v):
    if ty.startswith('enum:'):
        return v in ty[5:].split(',')
    if ty.startswith('pct'):
        return t_uint(v) and int(v) <= 100
    if ty.startswith('range:'):
        lo, hi = ty[6:].split('-')
        return t_uint(v) and int(lo) <= int(v) <= int(hi)
    return T[ty](v)


class Refuse(Exception):
    pass


def split_lines(raw, maxbytes=1 << 20):
    if len(raw) > maxbytes:
        raise Refuse('too_large')
    if not raw.endswith(LF):
        raise Refuse('bad_format: no final LF')
    for b in raw:
        if b != 10 and not (0x20 <= b <= 0x7e):
            raise Refuse('bad_format: byte %d' % b)
    lines = raw[:-1].split(LF)
    if len(lines) > 2048:
        raise Refuse('too_large')
    return [l.decode('ascii') for l in lines]


def parse(raw, schema):
    """schema: {format, versions, top:[(key,type,required)], tail:{action:[...]} or None,
    sections:[(kind, named, [(key,type,required)])]}. Returns a dict. Raises Refuse."""
    lines = split_lines(raw)
    pos = 0
    out = {'top': {}, 'sections': []}

    def key_line(spec_list, ln_iter_pos, allow_tail=False):
        pass

    def take_keys(specs, pos):
        got = {}
        for key, ty, req in specs:
            if pos < len(lines) and lines[pos].startswith(key + ' = '):
                v = lines[pos][len(key) + 3:]
                if not v or v != v.strip(' ') or len(v) > 1024:
                    raise Refuse('bad_format: value of %s' % key)
                if not typecheck(ty, v):
                    raise Refuse('bad_format: type of %s' % key)
                got[key] = v
                pos += 1
            elif req:
                raise Refuse('bad_format: missing %s' % key)
        return got, pos

    # first two lines
    if len(lines) < 2:
        raise Refuse('bad_format')
    if lines[0] != 'format = ' + schema['format']:
        raise Refuse('bad_format: format')
    m = re.match(r'^version = ([1-9][0-9]{0,3})$', lines[1])
    if not m:
        raise Refuse('bad_format: version')
    if int(m.group(1)) not in schema['versions']:
        raise Refuse('bad_version')
    out['top']['format'] = schema['format']
    out['top']['version'] = m.group(1)
    pos = 2
    got, pos = take_keys(schema['top'], pos)
    out['top'].update(got)
    if schema.get('tail'):
        act = out['top'].get('action')
        if act not in schema['tail']:
            raise Refuse('bad_format: action')
        got, pos = take_keys(schema['tail'][act], pos)
        out['top'].update(got)
    last_rank = -1
    last_name = None
    seen = set()
    while pos < len(lines):
        if lines[pos] != '':
            raise Refuse('bad_format: expected a section')
        pos += 1
        if pos >= len(lines):
            raise Refuse('bad_format: blank at end')
        m = re.match(r'^\[([a-z][a-z0-9_]{0,31}) (%s)\]$' % NAME, lines[pos])
        if not m:
            raise Refuse('bad_format: section header')
        kind, name = m.group(1), m.group(2)
        ranks = [k for k, _, _ in schema['sections']]
        if kind not in ranks:
            raise Refuse('bad_format: unknown section')
        rank = ranks.index(kind)
        if rank < last_rank or (rank == last_rank and not name > last_name):
            raise Refuse('bad_format: section order')
        if (kind, name) in seen:
            raise Refuse('bad_format: repeated section')
        seen.add((kind, name))
        last_rank, last_name = rank, name
        pos += 1
        got, pos = take_keys(schema['sections'][rank][2], pos)
        out['sections'].append((kind, name, got))
    return out


def write(doc, schema):
    lines = ['format = ' + schema['format'], 'version = ' + doc['top']['version']]
    specs = list(schema['top'])
    if schema.get('tail'):
        specs = specs + schema['tail'][doc['top']['action']]
    for key, ty, req in specs:
        if key in doc['top']:
            lines.append('%s = %s' % (key, doc['top'][key]))
    for kind, name, got in doc['sections']:
        lines.append('')
        lines.append('[%s %s]' % (kind, name))
        specs = [s for k, n, s in schema['sections'] if k == kind][0]
        for key, ty, req in specs:
            if key in got:
                lines.append('%s = %s' % (key, got[key]))
    return ('\n'.join(lines) + '\n').encode('ascii')


def check(raw, schema):
    """The rule: valid only if writing the parsed document back gives the same bytes."""
    doc = parse(raw, schema)
    if write(doc, schema) != raw:
        raise Refuse('bad_format: not canonical')
    return doc


INTENT = {
    'format': 'starwalk-intent', 'versions': {1},
    'top': [('id', 'id', True), ('node', 'name', True), ('app', 'name', True), ('environment', 'name', True), ('generation', 'uint', True),
            ('created', 'time', True), ('expires', 'time', True), ('proposer', 'name', True), ('action', 'name', True), ('reason', 'text', True)],
    'tail': {'deploy': [('image', 'image', True), ('port', 'port', True), ('health', 'health', True),
                        ('health_wait', 'uint', False), ('memory_mb', 'uint', False), ('cpu_millis', 'uint', False)],
             'remove': []},
    'sections': [],
}

POLICY = {
    'format': 'starwalk-policy', 'versions': {1},
    'top': [('policy_version', 'uint', True), ('applies_to', 'list(name)*', True), ('max_validity', 'uint', True), ('registries', 'list(registry)', True),
            ('memory_mb_per_app', 'uint', True), ('cpu_millis_per_app', 'uint', False), ('apps_max', 'uint', True),
            ('app_ports_first', 'port', False), ('app_ports_last', 'port', False),
            ('power_config', 'bool', True), ('power_self_update', 'bool', True), ('power_software_keys', 'bool', True)],
    'sections': [('environment', True, [('signers', 'uint', True), ('verify_required', 'bool', False)]),
                 ('app', True, [('environment', 'name', True)]),
                 ('signer', True, [('key_1', 'pubkey', True), ('key_2', 'pubkey', False), ('key_3', 'pubkey', False), ('key_4', 'pubkey', False),
                                   ('apps', 'list(name)*', True), ('actions', 'list(action)*', True)])],
}

OWNER = {
    'format': 'starwalk-owner', 'versions': {1},
    'top': [('required', 'uint', True), ('key_1', 'pubkey', True), ('key_2', 'pubkey', False), ('key_3', 'pubkey', False)],
    'sections': [],
}
# the section table above has the shape (kind, named, specs); parse() reads index 2 for the specs
