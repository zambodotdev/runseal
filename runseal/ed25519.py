"""Pure Python Ed25519, adapted from the RFC 8032 reference implementation.

Zero dependency by design: the Runseal verifier must run anywhere Python
runs, with nothing to install. Signing is slow in pure Python (tens of
milliseconds), which is fine for one signature per run.
"""
import hashlib

b = 256
q = 2 ** 255 - 19
l = 2 ** 252 + 27742317777372353535851937790883648493


def _H(m):
    return hashlib.sha512(m).digest()


def _expmod(b_, e, m):
    return pow(b_, e, m)


def _inv(x):
    return pow(x, q - 2, q)


d = -121665 * _inv(121666) % q
I = pow(2, (q - 1) // 4, q)


def _xrecover(y):
    xx = (y * y - 1) * _inv(d * y * y + 1)
    x = pow(xx, (q + 3) // 8, q)
    if (x * x - xx) % q != 0:
        x = (x * I) % q
    if x % 2 != 0:
        x = q - x
    return x


By = 4 * _inv(5) % q
Bx = _xrecover(By)
B = [Bx % q, By % q]


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    denom = _inv(1 + d * x1 * x2 * y1 * y2)
    x3 = (x1 * y2 + x2 * y1) * denom
    denom2 = _inv(1 - d * x1 * x2 * y1 * y2)
    y3 = (y1 * y2 + x1 * x2) * denom2
    return [x3 % q, y3 % q]


def _scalarmult(P, e):
    if e == 0:
        return [0, 1]
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _encodeint(y):
    bits = [(y >> i) & 1 for i in range(b)]
    return bytes([sum([bits[i * 8 + j] << j for j in range(8)]) for i in range(b // 8)])


def _encodepoint(P):
    bits = [(P[1] >> i) & 1 for i in range(b - 1)] + [P[0] & 1]
    return bytes([sum([bits[i * 8 + j] << j for j in range(8)]) for i in range(b // 8)])


def _bit(h, i):
    return (h[i // 8] >> (i % 8)) & 1


def publickey(seed32):
    """seed32: 32 bytes. Returns 32 byte public key."""
    h = _H(seed32)
    a = 2 ** (b - 2) + sum(2 ** i * _bit(h, i) for i in range(3, b - 2))
    A = _scalarmult(B, a)
    return _encodepoint(A)


def signature(message, seed32, pk):
    h = _H(seed32)
    a = 2 ** (b - 2) + sum(2 ** i * _bit(h, i) for i in range(3, b - 2))
    r = int.from_bytes(_H(h[b // 8:b // 4] + message), "little") % l
    R = _scalarmult(B, r)
    S = (r + int.from_bytes(_H(_encodepoint(R) + pk + message), "little") * a) % l
    return _encodepoint(R) + _encodeint(S)


def _decodeint(s):
    return int.from_bytes(s, "little")


def _decodepoint(s):
    y = sum(2 ** i * _bit(s, i) for i in range(0, b - 1))
    x = _xrecover(y)
    if x & 1 != _bit(s, b - 1):
        x = q - x
    P = [x, y]
    if not _isoncurve(P):
        raise ValueError("not on curve")
    return P


def _isoncurve(P):
    x, y = P
    return (-x * x + y * y - 1 - d * x * x * y * y) % q == 0


def checkvalid(sig, message, pk):
    """Returns True or False. Never raises for a bad signature."""
    try:
        if len(sig) != b // 4:
            return False
        if len(pk) != b // 8:
            return False
        R = _decodepoint(sig[0:b // 8])
        A = _decodepoint(pk)
        S = _decodeint(sig[b // 8:b // 4])
        if S >= l:
            return False
        h = int.from_bytes(_H(sig[0:b // 8] + pk + message), "little")
        return _scalarmult(B, S) == _edwards(R, _scalarmult(A, h))
    except Exception:
        return False
