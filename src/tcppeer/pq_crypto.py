"""Pure-Python X25519MLKEM768 + HKDF-SHA256 + AES-256-GCM for TCPeer (zero C code).

Uses Python's built-in ``hashlib`` (SHA3-256, SHA3-512, SHAKE128, SHAKE256) for
FIPS 203 ML-KEM-768, pure-Python constant-time RFC 7748 X25519, and ``cryptography``
for hardware-accelerated AES-256-GCM record encryption.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import os
import struct

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEM_ALG = "X25519MLKEM768"
CIPHER_ALG = "AES-256-GCM"

MLKEM_PK_BYTES = 1184
MLKEM_SK_BYTES = 2400
MLKEM_CT_BYTES = 1088
MLKEM_SS_BYTES = 32
X25519_BYTES = 32

PK_BYTES = MLKEM_PK_BYTES + X25519_BYTES  # 1216
SK_BYTES = MLKEM_SK_BYTES + X25519_BYTES  # 2432
CT_BYTES = MLKEM_CT_BYTES + X25519_BYTES  # 1120
SS_BYTES = MLKEM_SS_BYTES + X25519_BYTES  # 64
KEY_BYTES = 32
TAG_BYTES = 16
NONCE_BYTES = 12
MAX_FRAME_BYTES = 128 * 1024

# =========================================================================
# RFC 7748: X25519 (pure Python, constant-time Montgomery ladder)
# =========================================================================

_P = (1 << 255) - 19
_A24 = 121665


def _cswap(swap: int, x_2: int, x_3: int) -> tuple[int, int]:
    mask = -swap
    dummy = mask & (x_2 ^ x_3)
    return x_2 ^ dummy, x_3 ^ dummy


def x25519(scalar: bytes, u_bytes: bytes) -> bytes:
    k_list = bytearray(scalar)
    k_list[0] &= 248
    k_list[31] = (k_list[31] & 127) | 64
    k = int.from_bytes(k_list, "little")

    u_list = bytearray(u_bytes)
    u_list[31] &= 127
    x_1 = int.from_bytes(u_list, "little")

    x_2, z_2 = 1, 0
    x_3, z_3 = x_1, 1
    swap = 0
    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        x_2, x_3 = _cswap(swap, x_2, x_3)
        z_2, z_3 = _cswap(swap, z_2, z_3)
        swap = k_t

        a = (x_2 + z_2) % _P
        aa = (a * a) % _P
        b = (x_2 - z_2) % _P
        bb = (b * b) % _P
        e = (aa - bb) % _P
        c = (x_3 + z_3) % _P
        d = (x_3 - z_3) % _P
        da = (d * a) % _P
        cb = (c * b) % _P
        x_3 = pow(da + cb, 2, _P)
        z_3 = (x_1 * pow(da - cb, 2, _P)) % _P
        x_2 = (aa * bb) % _P
        z_2 = (e * (aa + _A24 * e)) % _P

    x_2, x_3 = _cswap(swap, x_2, x_3)
    z_2, z_3 = _cswap(swap, z_2, z_3)
    res = (x_2 * pow(z_2, _P - 2, _P)) % _P
    return res.to_bytes(32, "little")


def x25519_base(scalar: bytes) -> bytes:
    return x25519(scalar, b"\x09" + b"\x00" * 31)


# =========================================================================
# FIPS 203: ML-KEM-768 (pure Python, using stdlib hashlib SHA3/SHAKE)
# =========================================================================

_N = 256
_Q = 3329
_K = 3


def _bitrev7(x: int) -> int:
    r = 0
    for _ in range(7):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


_ZETAS = [pow(17, _bitrev7(i), _Q) for i in range(128)]
_GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, _Q) for i in range(128)]


def _ntt(f_in: list[int]) -> list[int]:
    f = list(f_in)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = _ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = (zeta * f[j + length]) % _Q
                f[j + length] = (f[j] - t) % _Q
                f[j] = (f[j] + t) % _Q
        length >>= 1
    return f


def _invntt(f_in: list[int]) -> list[int]:
    f = list(f_in)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = _ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % _Q
                f[j + length] = (zeta * (f[j + length] - t)) % _Q
        length <<= 1
    return [(x * 3303) % _Q for x in f]


def _basemul(f: list[int], g: list[int]) -> list[int]:
    h = [0] * _N
    for i in range(128):
        a0, a1 = f[2 * i], f[2 * i + 1]
        b0, b1 = g[2 * i], g[2 * i + 1]
        gam = _GAMMAS[i]
        h[2 * i] = (a0 * b0 + a1 * b1 * gam) % _Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % _Q
    return h


def _poly_add(a: list[int], b: list[int]) -> list[int]:
    return [(x + y) % _Q for x, y in zip(a, b)]


def _poly_sub(a: list[int], b: list[int]) -> list[int]:
    return [(x - y) % _Q for x, y in zip(a, b)]


def _sample_ntt(rho: bytes, x: int, y: int) -> list[int]:
    # Request enough SHAKE128 bytes up front (expected ~510B, 840B covers >>99.9999%)
    stream = hashlib.shake_128(rho + bytes((x, y))).digest(1024)
    a: list[int] = []
    pos = 0
    while len(a) < _N:
        if pos + 3 > len(stream):
            stream = hashlib.shake_128(rho + bytes((x, y))).digest(len(stream) + 512)
        c0, c1, c2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        d1 = c0 + 256 * (c1 & 0x0F)
        d2 = (c1 >> 4) + 16 * c2
        if d1 < _Q:
            a.append(d1)
        if d2 < _Q and len(a) < _N:
            a.append(d2)
    return a


def _sample_cbd2(buf: bytes) -> list[int]:
    f = [0] * _N
    for i in range(64):
        t = buf[2 * i] | (buf[2 * i + 1] << 8)
        d = (t & 0x5555) + ((t >> 1) & 0x5555)
        for j in range(4):
            a = (d >> (4 * j)) & 0x3
            b = (d >> (4 * j + 2)) & 0x3
            f[4 * i + j] = (a - b) % _Q
    return f


def _prf_eta2(s: bytes, b: int) -> bytes:
    return hashlib.shake_256(s + bytes((b,))).digest(128)


def _byte_encode(coeffs: list[int], d: int) -> bytes:
    out = bytearray(_N * d // 8)
    bitpos = 0
    for a in coeffs:
        for j in range(d):
            if (a >> j) & 1:
                out[bitpos >> 3] |= 1 << (bitpos & 7)
            bitpos += 1
    return bytes(out)


def _byte_decode(data: bytes, d: int) -> list[int]:
    coeffs = [0] * _N
    bitpos = 0
    for i in range(_N):
        a = 0
        for j in range(d):
            bit = (data[bitpos >> 3] >> (bitpos & 7)) & 1
            a |= bit << j
            bitpos += 1
        coeffs[i] = a % _Q if d == 12 else a
    return coeffs


def _compress(p: list[int], d: int) -> list[int]:
    mask = (1 << d) - 1
    return [((((x % _Q) << d) + (_Q // 2)) // _Q) & mask for x in p]


def _decompress(p: list[int], d: int) -> list[int]:
    half = 1 << (d - 1)
    return [((y * _Q + half) >> d) for y in p]


def _kpke_keygen(d: bytes) -> tuple[bytes, bytes]:
    g = hashlib.sha3_512(d + bytes((_K,))).digest()
    rho, sigma = g[:32], g[32:]
    a_mat = [[_sample_ntt(rho, j, i) for j in range(_K)] for i in range(_K)]
    s = [_ntt(_sample_cbd2(_prf_eta2(sigma, i))) for i in range(_K)]
    e = [_ntt(_sample_cbd2(_prf_eta2(sigma, _K + i))) for i in range(_K)]
    ek = bytearray()
    dk = bytearray()
    for i in range(_K):
        t = e[i]
        for j in range(_K):
            t = _poly_add(t, _basemul(a_mat[i][j], s[j]))
        ek.extend(_byte_encode(t, 12))
        dk.extend(_byte_encode(s[i], 12))
    ek.extend(rho)
    return bytes(ek), bytes(dk)


def _kpke_encrypt(ek: bytes, m: bytes, r_seed: bytes) -> bytes:
    t = [_byte_decode(ek[i * 384 : (i + 1) * 384], 12) for i in range(_K)]
    rho = ek[_K * 384 :]
    a_mat = [[_sample_ntt(rho, j, i) for j in range(_K)] for i in range(_K)]
    y = [_ntt(_sample_cbd2(_prf_eta2(r_seed, i))) for i in range(_K)]
    e1 = [_sample_cbd2(_prf_eta2(r_seed, _K + i)) for i in range(_K)]
    e2 = _sample_cbd2(_prf_eta2(r_seed, 2 * _K))

    ct = bytearray()
    for i in range(_K):
        acc = [0] * _N
        for j in range(_K):
            acc = _poly_add(acc, _basemul(a_mat[j][i], y[j]))
        u = _poly_add(_invntt(acc), e1[i])
        ct.extend(_byte_encode(_compress(u, 10), 10))

    acc_v = [0] * _N
    for j in range(_K):
        acc_v = _poly_add(acc_v, _basemul(t[j], y[j]))
    mu = _decompress(_byte_decode(m, 1), 1)
    v = _poly_add(_poly_add(_invntt(acc_v), e2), mu)
    ct.extend(_byte_encode(_compress(v, 4), 4))
    return bytes(ct)


def _kpke_decrypt(dk_pke: bytes, ct: bytes) -> bytes:
    u = [_ntt(_decompress(_byte_decode(ct[i * 320 : (i + 1) * 320], 10), 10)) for i in range(_K)]
    s = [_byte_decode(dk_pke[i * 384 : (i + 1) * 384], 12) for i in range(_K)]
    v = _decompress(_byte_decode(ct[_K * 320 :], 4), 4)
    acc = [0] * _N
    for i in range(_K):
        acc = _poly_add(acc, _basemul(s[i], u[i]))
    return _byte_encode(_compress(_poly_sub(v, _invntt(acc)), 1), 1)


def _mlkem_check_ek(ek: bytes) -> bool:
    for i in range(0, _K * 384, 3):
        a = ek[i] | ((ek[i + 1] & 0x0F) << 8)
        b = (ek[i + 1] >> 4) | (ek[i + 2] << 4)
        if a >= _Q or b >= _Q:
            return False
    return True


def pq_keygen() -> tuple[bytes, bytes]:
    d = os.urandom(32)
    z = os.urandom(32)
    x_sk = os.urandom(32)
    ek, dk_pke = _kpke_keygen(d)
    h_ek = hashlib.sha3_256(ek).digest()
    dk = dk_pke + ek + h_ek + z
    x_pk = x25519_base(x_sk)
    return ek + x_pk, dk + x_sk


def pq_encap(pk: bytes) -> tuple[bytes, bytes]:
    if len(pk) != PK_BYTES:
        raise ValueError(f"Expected {PK_BYTES}-byte X25519MLKEM768 public key, got {len(pk)}")
    ek, x_pk = pk[:MLKEM_PK_BYTES], pk[MLKEM_PK_BYTES:]
    if not _mlkem_check_ek(ek):
        raise ValueError("Invalid ML-KEM-768 encapsulation key (modulus check failed)")
    m = os.urandom(32)
    kr = hashlib.sha3_512(m + hashlib.sha3_256(ek).digest()).digest()
    ct_mlkem = _kpke_encrypt(ek, m, kr[32:])
    ss_mlkem = kr[:32]
    x_eph = os.urandom(32)
    ct_x = x25519_base(x_eph)
    ss_x = x25519(x_eph, x_pk)
    if ss_x == b"\x00" * 32:
        raise ValueError("Rejected low-order X25519 public key")
    return ct_mlkem + ct_x, ss_mlkem + ss_x


def pq_decap(ct: bytes, sk: bytes) -> bytes:
    if len(ct) != CT_BYTES:
        raise ValueError(f"Expected {CT_BYTES}-byte X25519MLKEM768 ciphertext, got {len(ct)}")
    if len(sk) != SK_BYTES:
        raise ValueError(f"Expected {SK_BYTES}-byte X25519MLKEM768 secret key, got {len(sk)}")
    ct_mlkem, ct_x = ct[:MLKEM_CT_BYTES], ct[MLKEM_CT_BYTES:]
    dk, x_sk = sk[:MLKEM_SK_BYTES], sk[MLKEM_SK_BYTES:]
    dk_pke = dk[:1152]
    ek_pke = dk[1152 : 1152 + MLKEM_PK_BYTES]
    h_ek = dk[1152 + MLKEM_PK_BYTES : 1152 + MLKEM_PK_BYTES + 32]
    z = dk[1152 + MLKEM_PK_BYTES + 32 :]

    m_prime = _kpke_decrypt(dk_pke, ct_mlkem)
    kr = hashlib.sha3_512(m_prime + h_ek).digest()
    k_bar = hashlib.shake_256(z + ct_mlkem).digest(32)
    c_prime = _kpke_encrypt(ek_pke, m_prime, kr[32:])
    ss_mlkem = kr[:32] if hmac.compare_digest(ct_mlkem, c_prime) else k_bar

    ss_x = x25519(x_sk, ct_x)
    if ss_x == b"\x00" * 32:
        raise ValueError("Rejected low-order X25519 ciphertext")
    return ss_mlkem + ss_x


# =========================================================================
# HKDF-SHA256 + AES-256-GCM record framing
# =========================================================================

def _hkdf_expand(prk: bytes, info: bytes, length: int = KEY_BYTES) -> bytes:
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])


def derive_session_keys(
    shared_secret: bytes,
    password: str,
    kem_pub: bytes,
    kem_ct: bytes,
) -> tuple[bytes, bytes]:
    """Derive directional AES-256-GCM keys (k_init_to_resp, k_resp_to_init).

    Using ``salt=password`` prevents even an active MITM from decrypting AUTH or data
    without knowing the network password.
    """
    prk = hmac.new(password.encode("utf-8"), shared_secret, hashlib.sha256).digest()
    info = (
        b"TCPeer-X25519MLKEM768-AES256GCM\n"
        + hashlib.sha256(kem_pub).digest()
        + hashlib.sha256(kem_ct).digest()
    )
    k_c2s = _hkdf_expand(prk, info + b"\nc2s", KEY_BYTES)
    k_s2c = _hkdf_expand(prk, info + b"\ns2c", KEY_BYTES)
    return k_c2s, k_s2c


def encode_b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def decode_b64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _nonce_and_aad(seq: int) -> tuple[bytes, bytes]:
    seq_bytes = struct.pack("!Q", seq)
    return b"\x00\x00\x00\x00" + seq_bytes, seq_bytes


class AesGcmCipher:
    """Stateful directional AES-256-GCM record cipher with monotonic 64-bit sequence."""

    def __init__(self, send_key: bytes, recv_key: bytes) -> None:
        self._send = AESGCM(send_key)
        self._recv = AESGCM(recv_key)
        self._send_seq = 0
        self._recv_seq = 0

    def encrypt_frame(self, plaintext: bytes) -> bytes:
        nonce, aad = _nonce_and_aad(self._send_seq)
        self._send_seq += 1
        ct = self._send.encrypt(nonce, plaintext, aad)
        return struct.pack("!I", len(ct)) + ct

    def decrypt_record(self, ct: bytes) -> bytes:
        nonce, aad = _nonce_and_aad(self._recv_seq)
        self._recv_seq += 1
        return self._recv.decrypt(nonce, ct, aad)


class EncryptedStreamReader:
    """Drop-in async reader wrapper decrypting length-prefixed AES-256-GCM records."""

    def __init__(self, reader: asyncio.StreamReader, cipher: AesGcmCipher) -> None:
        self._reader = reader
        self._cipher = cipher
        self._buf = bytearray()

    async def _fill_one(self) -> bool:
        try:
            header = await self._reader.readexactly(4)
        except asyncio.IncompleteReadError:
            return False
        (length,) = struct.unpack("!I", header)
        if length < TAG_BYTES or length > MAX_FRAME_BYTES:
            raise ValueError(f"Invalid encrypted frame length: {length}")
        ct = await self._reader.readexactly(length)
        pt = self._cipher.decrypt_record(ct)
        self._buf.extend(pt)
        return True

    async def readexactly(self, n: int) -> bytes:
        while len(self._buf) < n:
            if not await self._fill_one():
                partial = bytes(self._buf)
                self._buf.clear()
                raise asyncio.IncompleteReadError(partial, n)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def read(self, n: int = -1) -> bytes:
        if not self._buf:
            if not await self._fill_one():
                return b""
        if n < 0 or n >= len(self._buf):
            out = bytes(self._buf)
            self._buf.clear()
            return out
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def readline(self) -> bytes:
        return await self.readuntil(b"\n")

    async def readuntil(self, separator: bytes = b"\n") -> bytes:
        while True:
            idx = self._buf.find(separator)
            if idx != -1:
                end = idx + len(separator)
                out = bytes(self._buf[:end])
                del self._buf[:end]
                return out
            if not await self._fill_one():
                partial = bytes(self._buf)
                self._buf.clear()
                raise asyncio.IncompleteReadError(partial, None)


class EncryptedStreamWriter:
    """Drop-in async writer wrapper encrypting into length-prefixed AES-256-GCM records."""

    def __init__(self, writer: asyncio.StreamWriter, cipher: AesGcmCipher) -> None:
        self._writer = writer
        self._cipher = cipher

    def write(self, data: bytes) -> None:
        if not data:
            return
        mv = memoryview(data)
        chunk_max = 65_500
        for off in range(0, len(mv), chunk_max):
            chunk = bytes(mv[off : off + chunk_max])
            self._writer.write(self._cipher.encrypt_frame(chunk))

    def writelines(self, lines) -> None:
        for line in lines:
            self.write(line)

    async def drain(self) -> None:
        await self._writer.drain()

    def close(self) -> None:
        self._writer.close()

    def is_closing(self) -> bool:
        return self._writer.is_closing()

    async def wait_closed(self) -> None:
        await self._writer.wait_closed()

    def get_extra_info(self, name: str, default=None):
        return self._writer.get_extra_info(name, default)

    @property
    def transport(self):
        return self._writer.transport


async def pq_handshake_p2p_async(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    my_peer_id: str,
    secret: str,
    *,
    read_control_fn,
    control_msg_cls,
    timeout: float = 5.0,
) -> tuple[EncryptedStreamReader, EncryptedStreamWriter, str]:
    """Symmetric X25519MLKEM768 + AES-256-GCM P2P handshake (works on Simultaneous-Open)."""
    my_pk, my_sk = pq_keygen()
    writer.write(control_msg_cls("KEM-HELLO", {
        "Peer-ID": my_peer_id,
        "KEM-Alg": KEM_ALG,
        "KEM-Pub": encode_b64(my_pk),
        "Cipher": CIPHER_ALG,
    }).encode())
    await writer.drain()
    peer_hello = await asyncio.wait_for(read_control_fn(reader), timeout=timeout)
    if peer_hello.command != "KEM-HELLO":
        raise ValueError("Direct peer did not send KEM-HELLO (X25519MLKEM768 required)")
    if (peer_hello.get("KEM-Alg") or "") != KEM_ALG or (peer_hello.get("Cipher") or "") != CIPHER_ALG:
        raise ValueError("Unsupported direct peer KEM or cipher")
    remote_peer_id = peer_hello.get("Peer-ID") or ""
    if not remote_peer_id:
        raise ValueError("Direct peer KEM-HELLO missing Peer-ID")
    peer_pk = decode_b64(peer_hello.get("KEM-Pub") or "")

    is_initiator = my_peer_id < remote_peer_id
    if is_initiator:
        kem_reply = await asyncio.wait_for(read_control_fn(reader), timeout=timeout)
        if kem_reply.command != "KEM-REPLY":
            raise ValueError("Direct peer did not send KEM-REPLY")
        kem_ct = decode_b64(kem_reply.get("KEM-CT") or "")
        shared_secret = pq_decap(kem_ct, my_sk)
        k_i2r, k_r2i = derive_session_keys(shared_secret, secret, my_pk, kem_ct)
        cipher = AesGcmCipher(send_key=k_i2r, recv_key=k_r2i)
    else:
        kem_ct, shared_secret = pq_encap(peer_pk)
        writer.write(control_msg_cls("KEM-REPLY", {
            "KEM-Alg": KEM_ALG,
            "KEM-CT": encode_b64(kem_ct),
            "Cipher": CIPHER_ALG,
        }).encode())
        await writer.drain()
        k_i2r, k_r2i = derive_session_keys(shared_secret, secret, peer_pk, kem_ct)
        cipher = AesGcmCipher(send_key=k_r2i, recv_key=k_i2r)
    return EncryptedStreamReader(reader, cipher), EncryptedStreamWriter(writer, cipher), remote_peer_id
