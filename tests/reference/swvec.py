"""Throwaway reference code for the phase 0 worked examples. Never part of the repo.

Pure Python Ed25519 (RFC 8032), an SSHSIG reader and verifier, and a software authenticator
that makes sk-ssh-ed25519 signatures the way a hardware key would, so OpenSSH can check them.
"""
import base64
import hashlib
import struct

# ---------------------------------------------------------------- Ed25519, RFC 8032 section 6
p = 2**255 - 19
q = 2**252 + 27742317777372353535851937790883648493


def sha512(s):
    return hashlib.sha512(s).digest()


def modp_inv(x):
    return pow(x, p - 2, p)


d = -121665 * modp_inv(121666) % p
modp_sqrt_m1 = pow(2, (p - 1) // 4, p)


def sha512_modq(s):
    return int.from_bytes(sha512(s), 'little') % q


def point_add(P, Q):
    A, B = (P[1] - P[0]) * (Q[1] - Q[0]) % p, (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C, D = 2 * P[3] * Q[3] * d % p, 2 * P[2] * Q[2] % p
    E, F, G_, H = B - A, D - C, D + C, B + A
    return (E * F % p, G_ * H % p, F * G_ % p, E * H % p)


def point_mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = point_add(Q, P)
        P = point_add(P, P)
        s >>= 1
    return Q


def point_equal(P, Q):
    if (P[0] * Q[2] - Q[0] * P[2]) % p != 0:
        return False
    if (P[1] * Q[2] - Q[1] * P[2]) % p != 0:
        return False
    return True


def recover_x(y, sign):
    if y >= p:
        return None
    x2 = (y * y - 1) * modp_inv(d * y * y + 1)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = x * modp_sqrt_m1 % p
    if (x * x - x2) % p != 0:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


g_y = 4 * modp_inv(5) % p
g_x = recover_x(g_y, 0)
G = (g_x, g_y, 1, g_x * g_y % p)


def point_compress(P):
    zinv = modp_inv(P[2])
    x = P[0] * zinv % p
    y = P[1] * zinv % p
    return int.to_bytes(y | ((x & 1) << 255), 32, 'little')


def point_decompress(s):
    if len(s) != 32:
        raise ValueError('bad size')
    y = int.from_bytes(s, 'little')
    sign = y >> 255
    y &= (1 << 255) - 1
    x = recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % p)


def secret_expand(secret):
    h = sha512(secret)
    a = int.from_bytes(h[:32], 'little')
    a &= (1 << 254) - 8
    a |= (1 << 254)
    return a, h[32:]


def secret_to_public(secret):
    a, _ = secret_expand(secret)
    return point_compress(point_mul(a, G))


def ed_sign(secret, msg):
    a, prefix = secret_expand(secret)
    A = point_compress(point_mul(a, G))
    r = sha512_modq(prefix + msg)
    Rs = point_compress(point_mul(r, G))
    h = sha512_modq(Rs + A + msg)
    s = (r + h * a) % q
    return Rs + int.to_bytes(s, 32, 'little')


def ed_verify(public, msg, signature):
    if len(public) != 32 or len(signature) != 64:
        return False
    A = point_decompress(public)
    if not A:
        return False
    Rs = signature[:32]
    R = point_decompress(Rs)
    if not R:
        return False
    s = int.from_bytes(signature[32:], 'little')
    if s >= q:
        return False
    h = sha512_modq(Rs + public + msg)
    return point_equal(point_mul(s, G), point_add(R, point_mul(h, A)))


# ---------------------------------------------------------------- SSH wire helpers
def put_string(b):
    return struct.pack('>I', len(b)) + b


def get_string(b, off):
    if off + 4 > len(b):
        raise ValueError('short')
    n = struct.unpack('>I', b[off:off + 4])[0]
    if off + 4 + n > len(b):
        raise ValueError('short')
    return b[off + 4:off + 4 + n], off + 4 + n


BEGIN = b'-----BEGIN SSH SIGNATURE-----\n'
END = b'-----END SSH SIGNATURE-----\n'


def armor(blob):
    b64 = base64.b64encode(blob)
    lines = [b64[i:i + 70] for i in range(0, len(b64), 70)]
    return BEGIN + b'\n'.join(lines) + b'\n' + END


def dearmor(text):
    """Strict: exactly the form ssh-keygen writes."""
    if not text.startswith(BEGIN) or not text.endswith(END):
        raise ValueError('armor')
    body = text[len(BEGIN):-len(END)]
    if not body.endswith(b'\n'):
        raise ValueError('armor')
    lines = body[:-1].split(b'\n')
    for i, ln in enumerate(lines):
        if not ln or len(ln) > 70 or (len(ln) < 70 and i != len(lines) - 1):
            raise ValueError('line length')
    return base64.b64decode(b''.join(lines), validate=True)


def parse_sshsig(blob):
    if blob[:6] != b'SSHSIG':
        raise ValueError('magic')
    version = struct.unpack('>I', blob[6:10])[0]
    if version != 1:
        raise ValueError('version')
    off = 10
    pub, off = get_string(blob, off)
    ns, off = get_string(blob, off)
    reserved, off = get_string(blob, off)
    alg, off = get_string(blob, off)
    sig, off = get_string(blob, off)
    if off != len(blob):
        raise ValueError('trailing bytes')
    return pub, ns, reserved, alg, sig


def signed_data(ns, reserved, alg, message):
    if alg != b'sha512':
        raise ValueError('hash')
    return b'SSHSIG' + put_string(ns) + put_string(reserved) + put_string(alg) + put_string(hashlib.sha512(message).digest())


def verify_sshsig(armored, message, expect_ns, allowed_keys, need_flags=0):
    """Returns (ok, why). allowed_keys is a set of public key blobs."""
    pub, ns, reserved, alg, sig = parse_sshsig(dearmor(armored))
    if ns != expect_ns:
        return False, 'namespace'
    if reserved != b'':
        return False, 'reserved'
    if pub not in allowed_keys:
        return False, 'unknown key'
    data = signed_data(ns, reserved, alg, message)
    ktype, o = get_string(pub, 0)
    stype, so = get_string(sig, 0)
    if ktype == b'ssh-ed25519':
        key, o = get_string(pub, o)
        raw, so = get_string(sig, so)
        if stype != b'ssh-ed25519' or so != len(sig):
            return False, 'signature type'
        return (ed_verify(key, data, raw), 'bad signature')
    if ktype == b'sk-ssh-ed25519@openssh.com':
        key, o = get_string(pub, o)
        app, o = get_string(pub, o)
        raw, so = get_string(sig, so)
        flags = sig[so]
        counter = struct.unpack('>I', sig[so + 1:so + 5])[0]
        if stype != b'sk-ssh-ed25519@openssh.com' or so + 5 != len(sig):
            return False, 'signature type'
        if flags & need_flags != need_flags:
            return False, 'flags'
        signed = hashlib.sha256(app).digest() + bytes([flags]) + struct.pack('>I', counter) + hashlib.sha256(data).digest()
        return (ed_verify(key, signed, raw), 'bad signature')
    return False, 'key type'


def pubkey_blob_ed25519(key32):
    return put_string(b'ssh-ed25519') + put_string(key32)


def pubkey_blob_sk(key32, application=b'ssh:'):
    return put_string(b'sk-ssh-ed25519@openssh.com') + put_string(key32) + put_string(application)


def authorized_line(blob):
    t, _ = get_string(blob, 0)
    return t.decode() + ' ' + base64.b64encode(blob).decode()


def make_sk_sig(seed, message, namespace, application=b'ssh:', flags=0x01, counter=1):
    """A software authenticator: signs the way a FIDO2 key does for OpenSSH."""
    key32 = secret_to_public(seed)
    pub = pubkey_blob_sk(key32, application)
    data = signed_data(namespace, b'', b'sha512', message)
    signed = hashlib.sha256(application).digest() + bytes([flags]) + struct.pack('>I', counter) + hashlib.sha256(data).digest()
    raw = ed_sign(seed, signed)
    sigblob = put_string(b'sk-ssh-ed25519@openssh.com') + put_string(raw) + bytes([flags]) + struct.pack('>I', counter)
    blob = b'SSHSIG' + struct.pack('>I', 1) + put_string(pub) + put_string(namespace) + put_string(b'') + put_string(b'sha512') + put_string(sigblob)
    return armor(blob), pub


if __name__ == '__main__':
    # RFC 8032 test vector 1
    sec = bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')
    pub = bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
    sig = bytes.fromhex('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b')
    assert secret_to_public(sec) == pub
    assert ed_sign(sec, b'') == sig
    assert ed_verify(pub, b'', sig)
    assert not ed_verify(pub, b'x', sig)
    print('ed25519 matches RFC 8032 test vector 1')
