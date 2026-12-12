"""Pure Python Ed25519, adapted from the RFC 8032 reference implementation.

Zero dependency by design: the Runseal verifier must run anywhere Python
runs, with nothing to install. Point arithmetic runs in extended
coordinates (see _scalarmult_fast), so a signature check costs
milliseconds, not the ~0.5 s the affine reference formulas cost.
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


# Extended twisted Edwards coordinates (Hisil, Wong, Carter, Dawson):
# a point is (X, Y, Z, T) with x = X/Z, y = Y/Z, T = XY/Z. Addition
# and doubling in this form need NO field inversion, where the
# affine formulas above invert twice per point operation. The old
# affine path cost ~0.5 s per signature check (two inversions per
# point op, ~500 point ops per check), which made evidence-pack
# and verify-pack spend ~0.5 s per receipt in builtins.pow. The
# fast path below computes the identical points and converts back
# to affine with a single inversion at the end, so every verdict
# is bit-identical; only the cost changes.
_d2 = (2 * d) % q


def _to_ext(P):
    x, y = P
    return (x % q, y % q, 1, (x * y) % q)


def _to_affine(E):
    X, Y, Z, _T = E
    zinv = _inv(Z)
    return [(X * zinv) % q, (Y * zinv) % q]


def _ext_add(E1, E2):
    X1, Y1, Z1, T1 = E1
    X2, Y2, Z2, T2 = E2
    a = ((Y1 - X1) * (Y2 - X2)) % q
    b_ = ((Y1 + X1) * (Y2 + X2)) % q
    c = (_d2 * T1 * T2) % q
    dd = (2 * Z1 * Z2) % q
    e = (b_ - a) % q
    f = (dd - c) % q
    g = (dd + c) % q
    h = (b_ + a) % q
    return ((e * f) % q, (g * h) % q, (f * g) % q, (e * h) % q)


def _ext_double(E):
    X1, Y1, Z1, _T1 = E
    a = (X1 * X1) % q
    b_ = (Y1 * Y1) % q
    c = (2 * Z1 * Z1) % q
    dd = (-a) % q
    e = ((X1 + Y1) * (X1 + Y1) - a - b_) % q
    g = (dd + b_) % q
    f = (g - c) % q
    h = (dd - b_) % q
    return ((e * f) % q, (g * h) % q, (f * g) % q, (e * h) % q)


_IDENTITY_EXT = (0, 1, 1, 0)


def _scalarmult_fast(P, e):
    """Same point as _scalarmult(P, e), in affine coordinates,
    computed in extended coordinates: O(log e) point operations
    with no inversions until the final conversion."""
    if e == 0:
        return [0, 1]
    Q = _IDENTITY_EXT
    base = _to_ext(P)
    while e:
        if e & 1:
            Q = _ext_add(Q, base)
        base = _ext_double(base)
        e >>= 1
    return _to_affine(Q)


def _edwards_fast(P, Q):
    """Same point as _edwards(P, Q), via one extended addition."""
    return _to_affine(_ext_add(_to_ext(P), _to_ext(Q)))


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
    A = _scalarmult_fast(B, a)
    return _encodepoint(A)


def signature(message, seed32, pk):
    h = _H(seed32)
    a = 2 ** (b - 2) + sum(2 ** i * _bit(h, i) for i in range(3, b - 2))
    r = int.from_bytes(_H(h[b // 8:b // 4] + message), "little") % l
    R = _scalarmult_fast(B, r)
    S = (r + int.from_bytes(_H(_encodepoint(R) + pk + message), "little") * a) % l
    return _encodepoint(R) + _encodeint(S)


def _decodeint(s):
    return int.from_bytes(s, "little")


def _decodepoint(s):
    y = sum(2 ** i * _bit(s, i) for i in range(0, b - 1))
    if y >= q:
        # Non-canonical encoding: y is a field element, so only
        # 0 <= y < q is a canonical representative. Encodings with
        # y >= q are aliases of a smaller y under the mod q
        # arithmetic below and were silently accepted before
        # 0.5.12 (measured: y = q and y = q + 1 both decoded, and
        # checkvalid returned True under the alias in the discovery
        # controls). RFC 8032 decoding rejects them; so do we.
        raise ValueError("non-canonical point encoding: y >= q")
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
        return _scalarmult_fast(B, S) == _edwards_fast(R, _scalarmult_fast(A, h))
    except Exception:
        return False
