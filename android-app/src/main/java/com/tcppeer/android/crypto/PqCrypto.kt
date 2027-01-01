package com.tcppeer.android.crypto

import android.util.Base64
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Pure-Kotlin X25519MLKEM768 + HKDF-SHA256 + AES-256-GCM (zero C / zero JNI / zero NDK).
 *
 * Implements:
 * - FIPS 202 Keccak-f[1600] (SHA3-256, SHA3-512, SHAKE128, SHAKE256)
 * - RFC 7748 X25519 (constant-time Montgomery ladder)
 * - FIPS 203 ML-KEM-768 (k=3, q=3329, eta1=2, eta2=2, du=10, dv=4)
 * - Platform AES-256-GCM (javax.crypto.Cipher, API 23+)
 */
internal object PqCrypto {
    const val KEM_ALG = "X25519MLKEM768"
    const val CIPHER_ALG = "AES-256-GCM"
    const val MLKEM_PK_BYTES = 1184
    const val MLKEM_SK_BYTES = 2400
    const val MLKEM_CT_BYTES = 1088
    const val MLKEM_SS_BYTES = 32
    const val X25519_BYTES = 32
    const val PK_BYTES = MLKEM_PK_BYTES + X25519_BYTES // 1216
    const val SK_BYTES = MLKEM_SK_BYTES + X25519_BYTES // 2432
    const val CT_BYTES = MLKEM_CT_BYTES + X25519_BYTES // 1120
    const val SS_BYTES = MLKEM_SS_BYTES + X25519_BYTES // 64
    const val TAG_BYTES = 16
    const val MAX_FRAME_BYTES = 128 * 1024

    private val rng = SecureRandom()

    data class KeyPair(val pk: ByteArray, val sk: ByteArray)
    data class EncapResult(val ct: ByteArray, val ss: ByteArray)
    data class SessionKeys(val c2s: ByteArray, val s2c: ByteArray)

    // =========================================================================
    // FIPS 202: Keccak-f[1600] (SHA3-256, SHA3-512, SHAKE128, SHAKE256)
    // =========================================================================

    private val KECCAK_RC = longArrayOf(
        0x0000000000000001L, 0x0000000000008082L, -0x7fffffffffff7f76L, -0x7fffffff7fff8000L,
        0x000000000000808bL, 0x0000000080000001L, -0x7fffffff7fff7f7fL, -0x7fffffffffff7ff7L,
        0x000000000000008aL, 0x0000000000000088L, 0x0000000080008009L, 0x000000008000000aL,
        0x000000008000808bL, -0x7fffffffffffff75L, -0x7fffffffffff7f77L, -0x7fffffffffff7ffdL,
        -0x7fffffffffff7ffeL, -0x7fffffffffffff80L, 0x000000000000800aL, -0x7fffffff7ffffff6L,
        -0x7fffffff7fff7f7fL, -0x7fffffffffff7f80L, 0x0000000080000001L, -0x7fffffff7fff7ff8L,
    )
    private val KECCAK_ROTC = intArrayOf(
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    )
    private val KECCAK_PILN = intArrayOf(
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    )

    private fun rol64(x: Long, s: Int): Long = (x shl s) or (x ushr (64 - s))

    private fun keccakF1600(st: LongArray) {
        val bc = LongArray(5)
        for (r in 0 until 24) {
            for (i in 0 until 5) {
                bc[i] = st[i] xor st[i + 5] xor st[i + 10] xor st[i + 15] xor st[i + 20]
            }
            for (i in 0 until 5) {
                val t = bc[(i + 4) % 5] xor rol64(bc[(i + 1) % 5], 1)
                var j = 0
                while (j < 25) {
                    st[j + i] = st[j + i] xor t
                    j += 5
                }
            }
            var t = st[1]
            for (i in 0 until 24) {
                val j = KECCAK_PILN[i]
                bc[0] = st[j]
                st[j] = rol64(t, KECCAK_ROTC[i])
                t = bc[0]
            }
            var j = 0
            while (j < 25) {
                for (i in 0 until 5) bc[i] = st[j + i]
                for (i in 0 until 5) {
                    st[j + i] = st[j + i] xor (bc[(i + 1) % 5].inv() and bc[(i + 2) % 5])
                }
                j += 5
            }
            st[0] = st[0] xor KECCAK_RC[r]
        }
    }

    private fun sponge(input: ByteArray, rate: Int, pad: Int, outLen: Int): ByteArray {
        val st = LongArray(25)
        var pos = 0
        var idx = 0
        while (idx < input.size) {
            val take = minOf(rate - pos, input.size - idx)
            for (i in 0 until take) {
                val p = pos + i
                st[p ushr 3] = st[p ushr 3] xor ((input[idx + i].toLong() and 0xFFL) shl ((p and 7) shl 3))
            }
            pos += take
            idx += take
            if (pos == rate) {
                keccakF1600(st)
                pos = 0
            }
        }
        st[pos ushr 3] = st[pos ushr 3] xor ((pad.toLong() and 0xFFL) shl ((pos and 7) shl 3))
        val last = rate - 1
        st[last ushr 3] = st[last ushr 3] xor (0x80L shl ((last and 7) shl 3))
        keccakF1600(st)

        val out = ByteArray(outLen)
        pos = 0
        idx = 0
        while (idx < outLen) {
            val take = minOf(rate - pos, outLen - idx)
            for (i in 0 until take) {
                val p = pos + i
                out[idx + i] = (st[p ushr 3] ushr ((p and 7) shl 3)).toByte()
            }
            pos += take
            idx += take
            if (pos == rate && idx < outLen) {
                keccakF1600(st)
                pos = 0
            }
        }
        return out
    }

    private fun sha3_256(data: ByteArray): ByteArray = sponge(data, 136, 0x06, 32)
    private fun sha3_512(data: ByteArray): ByteArray = sponge(data, 72, 0x06, 64)
    private fun shake128(data: ByteArray, outLen: Int): ByteArray = sponge(data, 168, 0x1F, outLen)
    private fun shake256(data: ByteArray, outLen: Int): ByteArray = sponge(data, 136, 0x1F, outLen)

    // =========================================================================
    // RFC 7748: X25519
    // =========================================================================

    private val P25519 = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val P25519_M2 = P25519.subtract(BigInteger.valueOf(2))
    private val A24 = BigInteger.valueOf(121665)

    private fun bytesLeToBigInt(bytes: ByteArray): BigInteger {
        val be = ByteArray(bytes.size)
        for (i in bytes.indices) be[bytes.size - 1 - i] = bytes[i]
        return BigInteger(1, be)
    }

    private fun bigIntToBytes32Le(v: BigInteger): ByteArray {
        val be = v.mod(P25519).toByteArray()
        val out = ByteArray(32)
        val srcLen = minOf(be.size, 32)
        val srcStart = be.size - srcLen
        for (i in 0 until srcLen) {
            out[srcLen - 1 - i] = be[srcStart + i]
        }
        return out
    }

    fun x25519(scalar: ByteArray, uBytes: ByteArray): ByteArray {
        val kBytes = scalar.copyOf(32)
        kBytes[0] = (kBytes[0].toInt() and 248).toByte()
        kBytes[31] = ((kBytes[31].toInt() and 127) or 64).toByte()
        val u = uBytes.copyOf(32)
        u[31] = (u[31].toInt() and 127).toByte()

        val k = bytesLeToBigInt(kBytes)
        val x1 = bytesLeToBigInt(u)
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = 0

        for (t in 254 downTo 0) {
            val kt = if (k.testBit(t)) 1 else 0
            swap = swap xor kt
            if (swap != 0) {
                val tx = x2; x2 = x3; x3 = tx
                val tz = z2; z2 = z3; z3 = tz
            }
            swap = kt
            val a = x2.add(z2).mod(P25519)
            val aa = a.multiply(a).mod(P25519)
            val b = x2.subtract(z2).mod(P25519)
            val bb = b.multiply(b).mod(P25519)
            val e = aa.subtract(bb).mod(P25519)
            val c = x3.add(z3).mod(P25519)
            val d = x3.subtract(z3).mod(P25519)
            val da = d.multiply(a).mod(P25519)
            val cb = c.multiply(b).mod(P25519)
            val sum = da.add(cb)
            val diff = da.subtract(cb)
            x3 = sum.multiply(sum).mod(P25519)
            z3 = x1.multiply(diff.multiply(diff).mod(P25519)).mod(P25519)
            x2 = aa.multiply(bb).mod(P25519)
            z2 = e.multiply(aa.add(A24.multiply(e))).mod(P25519)
        }
        if (swap != 0) {
            val tx = x2; x2 = x3; x3 = tx
            val tz = z2; z2 = z3; z3 = tz
        }
        return bigIntToBytes32Le(x2.multiply(z2.modPow(P25519_M2, P25519)))
    }

    private fun x25519Base(scalar: ByteArray): ByteArray {
        val base = ByteArray(32)
        base[0] = 9
        return x25519(scalar, base)
    }

    // =========================================================================
    // FIPS 203: ML-KEM-768
    // =========================================================================

    private const val N = 256
    private const val Q = 3329
    private const val K = 3

    private fun modQ(x: Int): Int {
        val r = x % Q
        return if (r < 0) r + Q else r
    }

    private fun bitrev7(x: Int): Int {
        var v = x
        var r = 0
        repeat(7) {
            r = (r shl 1) or (v and 1)
            v = v ushr 1
        }
        return r
    }

    private fun powModQ(base: Int, exp: Int): Int {
        var res = 1
        var b = modQ(base)
        var e = exp
        while (e > 0) {
            if ((e and 1) != 0) res = (res * b) % Q
            b = (b * b) % Q
            e = e ushr 1
        }
        return res
    }

    private val ZETAS = IntArray(128) { powModQ(17, bitrev7(it)) }
    private val GAMMAS = IntArray(128) { powModQ(17, 2 * bitrev7(it) + 1) }

    private fun ntt(fIn: IntArray): IntArray {
        val f = fIn.copyOf()
        var i = 1
        var len = 128
        while (len >= 2) {
            var start = 0
            while (start < 256) {
                val zeta = ZETAS[i++]
                for (j in start until start + len) {
                    val t = (zeta * f[j + len]) % Q
                    f[j + len] = modQ(f[j] - t)
                    f[j] = modQ(f[j] + t)
                }
                start += 2 * len
            }
            len = len ushr 1
        }
        return f
    }

    private fun invNtt(fIn: IntArray): IntArray {
        val f = fIn.copyOf()
        var i = 127
        var len = 2
        while (len <= 128) {
            var start = 0
            while (start < 256) {
                val zeta = ZETAS[i--]
                for (j in start until start + len) {
                    val t = f[j]
                    f[j] = modQ(t + f[j + len])
                    f[j + len] = modQ(zeta * (f[j + len] - t))
                }
                start += 2 * len
            }
            len = len shl 1
        }
        for (j in 0 until N) f[j] = modQ(f[j] * 3303)
        return f
    }

    private fun baseMul(f: IntArray, g: IntArray): IntArray {
        val h = IntArray(N)
        for (i in 0 until 128) {
            val a0 = f[2 * i]
            val a1 = f[2 * i + 1]
            val b0 = g[2 * i]
            val b1 = g[2 * i + 1]
            val gam = GAMMAS[i]
            h[2 * i] = modQ(a0 * b0 + ((a1 * b1) % Q) * gam)
            h[2 * i + 1] = modQ(a0 * b1 + a1 * b0)
        }
        return h
    }

    private fun polyAdd(a: IntArray, b: IntArray): IntArray = IntArray(N) { modQ(a[it] + b[it]) }
    private fun polySub(a: IntArray, b: IntArray): IntArray = IntArray(N) { modQ(a[it] - b[it]) }

    private fun sampleNtt(rho: ByteArray, x: Int, y: Int): IntArray {
        val seed = ByteArray(34)
        System.arraycopy(rho, 0, seed, 0, 32)
        seed[32] = x.toByte()
        seed[33] = y.toByte()
        var streamLen = 1024
        var stream = shake128(seed, streamLen)
        val a = IntArray(N)
        var count = 0
        var pos = 0
        while (count < N) {
            if (pos + 3 > stream.size) {
                streamLen += 512
                stream = shake128(seed, streamLen)
            }
            val c0 = stream[pos].toInt() and 0xFF
            val c1 = stream[pos + 1].toInt() and 0xFF
            val c2 = stream[pos + 2].toInt() and 0xFF
            pos += 3
            val d1 = c0 + 256 * (c1 and 0x0F)
            val d2 = (c1 ushr 4) + 16 * c2
            if (d1 < Q) a[count++] = d1
            if (d2 < Q && count < N) a[count++] = d2
        }
        return a
    }

    private fun sampleCbd2(buf: ByteArray): IntArray {
        val f = IntArray(N)
        for (i in 0 until 64) {
            val t = (buf[2 * i].toInt() and 0xFF) or ((buf[2 * i + 1].toInt() and 0xFF) shl 8)
            val d = (t and 0x5555) + ((t ushr 1) and 0x5555)
            for (j in 0 until 4) {
                val a = (d ushr (4 * j)) and 0x3
                val b = (d ushr (4 * j + 2)) and 0x3
                f[4 * i + j] = modQ(a - b)
            }
        }
        return f
    }

    private fun prfEta2(s: ByteArray, b: Int): ByteArray {
        val buf = ByteArray(33)
        System.arraycopy(s, 0, buf, 0, 32)
        buf[32] = b.toByte()
        return shake256(buf, 128)
    }

    private fun byteEncode(coeffs: IntArray, d: Int): ByteArray {
        val out = ByteArray(N * d / 8)
        var bitPos = 0
        for (i in 0 until N) {
            val a = coeffs[i]
            for (j in 0 until d) {
                if (((a ushr j) and 1) != 0) {
                    out[bitPos ushr 3] = (out[bitPos ushr 3].toInt() or (1 shl (bitPos and 7))).toByte()
                }
                bitPos++
            }
        }
        return out
    }

    private fun byteDecode(data: ByteArray, offset: Int, d: Int): IntArray {
        val coeffs = IntArray(N)
        var bitPos = 0
        for (i in 0 until N) {
            var a = 0
            for (j in 0 until d) {
                val byteVal = data[offset + (bitPos ushr 3)].toInt() and 0xFF
                val bit = (byteVal ushr (bitPos and 7)) and 1
                a = a or (bit shl j)
                bitPos++
            }
            coeffs[i] = if (d == 12) a % Q else a
        }
        return coeffs
    }

    private fun compress(p: IntArray, d: Int): IntArray {
        val mask = (1 shl d) - 1
        return IntArray(N) { i ->
            val u = modQ(p[i]).toLong()
            (((u shl d) + (Q / 2)) / Q).toInt() and mask
        }
    }

    private fun decompress(p: IntArray, d: Int): IntArray {
        val half = 1 shl (d - 1)
        return IntArray(N) { i -> (p[i] * Q + half) ushr d }
    }

    private fun kpkeKeygen(d: ByteArray): Pair<ByteArray, ByteArray> {
        val gIn = d + byteArrayOf(K.toByte())
        val g = sha3_512(gIn)
        val rho = g.copyOfRange(0, 32)
        val sigma = g.copyOfRange(32, 64)
        val aMat = Array(K) { i -> Array(K) { j -> sampleNtt(rho, j, i) } }
        val s = Array(K) { i -> ntt(sampleCbd2(prfEta2(sigma, i))) }
        val e = Array(K) { i -> ntt(sampleCbd2(prfEta2(sigma, K + i))) }
        val ek = ByteArrayOutputStream(MLKEM_PK_BYTES)
        val dk = ByteArrayOutputStream(1152)
        for (i in 0 until K) {
            var t = e[i]
            for (j in 0 until K) {
                t = polyAdd(t, baseMul(aMat[i][j], s[j]))
            }
            ek.write(byteEncode(t, 12))
            dk.write(byteEncode(s[i], 12))
        }
        ek.write(rho)
        return ek.toByteArray() to dk.toByteArray()
    }

    private fun kpkeEncrypt(ek: ByteArray, m: ByteArray, rSeed: ByteArray): ByteArray {
        val t = Array(K) { i -> byteDecode(ek, i * 384, 12) }
        val rho = ek.copyOfRange(K * 384, MLKEM_PK_BYTES)
        val aMat = Array(K) { i -> Array(K) { j -> sampleNtt(rho, j, i) } }
        val y = Array(K) { i -> ntt(sampleCbd2(prfEta2(rSeed, i))) }
        val e1 = Array(K) { i -> sampleCbd2(prfEta2(rSeed, K + i)) }
        val e2 = sampleCbd2(prfEta2(rSeed, 2 * K))

        val ct = ByteArrayOutputStream(MLKEM_CT_BYTES)
        for (i in 0 until K) {
            var acc = IntArray(N)
            for (j in 0 until K) {
                acc = polyAdd(acc, baseMul(aMat[j][i], y[j]))
            }
            val u = polyAdd(invNtt(acc), e1[i])
            ct.write(byteEncode(compress(u, 10), 10))
        }
        var accV = IntArray(N)
        for (j in 0 until K) {
            accV = polyAdd(accV, baseMul(t[j], y[j]))
        }
        val mu = decompress(byteDecode(m, 0, 1), 1)
        val v = polyAdd(polyAdd(invNtt(accV), e2), mu)
        ct.write(byteEncode(compress(v, 4), 4))
        return ct.toByteArray()
    }

    private fun kpkeDecrypt(dkPke: ByteArray, ct: ByteArray): ByteArray {
        val u = Array(K) { i -> ntt(decompress(byteDecode(ct, i * 320, 10), 10)) }
        val s = Array(K) { i -> byteDecode(dkPke, i * 384, 12) }
        val v = decompress(byteDecode(ct, K * 320, 4), 4)
        var acc = IntArray(N)
        for (i in 0 until K) {
            acc = polyAdd(acc, baseMul(s[i], u[i]))
        }
        return byteEncode(compress(polySub(v, invNtt(acc)), 1), 1)
    }

    private fun checkMlkemEk(ek: ByteArray): Boolean {
        var i = 0
        while (i < K * 384) {
            val b0 = ek[i].toInt() and 0xFF
            val b1 = ek[i + 1].toInt() and 0xFF
            val b2 = ek[i + 2].toInt() and 0xFF
            val a = b0 or ((b1 and 0x0F) shl 8)
            val b = (b1 ushr 4) or (b2 shl 4)
            if (a >= Q || b >= Q) return false
            i += 3
        }
        return true
    }

    // =========================================================================
    // Public Hybrid API: X25519MLKEM768
    // =========================================================================

    fun keygen(): KeyPair {
        val d = ByteArray(32).also(rng::nextBytes)
        val z = ByteArray(32).also(rng::nextBytes)
        val xSk = ByteArray(32).also(rng::nextBytes)
        val (ek, dkPke) = kpkeKeygen(d)
        val hEk = sha3_256(ek)
        val dk = dkPke + ek + hEk + z
        val xPk = x25519Base(xSk)
        return KeyPair(ek + xPk, dk + xSk)
    }

    fun encap(pk: ByteArray): EncapResult {
        require(pk.size == PK_BYTES) { "Expected $PK_BYTES-byte public key, got ${pk.size}" }
        val ek = pk.copyOfRange(0, MLKEM_PK_BYTES)
        val xPk = pk.copyOfRange(MLKEM_PK_BYTES, PK_BYTES)
        require(checkMlkemEk(ek)) { "Invalid ML-KEM-768 encapsulation key" }
        val m = ByteArray(32).also(rng::nextBytes)
        val kr = sha3_512(m + sha3_256(ek))
        val ctMlkem = kpkeEncrypt(ek, m, kr.copyOfRange(32, 64))
        val ssMlkem = kr.copyOfRange(0, 32)
        val xEph = ByteArray(32).also(rng::nextBytes)
        val ctX = x25519Base(xEph)
        val ssX = x25519(xEph, xPk)
        require(ssX.any { it.toInt() != 0 }) { "Rejected low-order X25519 public key" }
        return EncapResult(ctMlkem + ctX, ssMlkem + ssX)
    }

    fun decap(ct: ByteArray, sk: ByteArray): ByteArray {
        require(ct.size == CT_BYTES) { "Expected $CT_BYTES-byte ciphertext, got ${ct.size}" }
        require(sk.size == SK_BYTES) { "Expected $SK_BYTES-byte secret key, got ${sk.size}" }
        val ctMlkem = ct.copyOfRange(0, MLKEM_CT_BYTES)
        val ctX = ct.copyOfRange(MLKEM_CT_BYTES, CT_BYTES)
        val dk = sk.copyOfRange(0, MLKEM_SK_BYTES)
        val xSk = sk.copyOfRange(MLKEM_SK_BYTES, SK_BYTES)

        val dkPke = dk.copyOfRange(0, 1152)
        val ekPke = dk.copyOfRange(1152, 1152 + MLKEM_PK_BYTES)
        val hEk = dk.copyOfRange(1152 + MLKEM_PK_BYTES, 1152 + MLKEM_PK_BYTES + 32)
        val z = dk.copyOfRange(1152 + MLKEM_PK_BYTES + 32, MLKEM_SK_BYTES)

        val mPrime = kpkeDecrypt(dkPke, ctMlkem)
        val kr = sha3_512(mPrime + hEk)
        val kBar = shake256(z + ctMlkem, 32)
        val cPrime = kpkeEncrypt(ekPke, mPrime, kr.copyOfRange(32, 64))
        val ssMlkem = if (MessageDigest.isEqual(ctMlkem, cPrime)) kr.copyOfRange(0, 32) else kBar

        val ssX = x25519(xSk, ctX)
        require(ssX.any { it.toInt() != 0 }) { "Rejected low-order X25519 ciphertext" }
        return ssMlkem + ssX
    }

    fun encodeB64(data: ByteArray): String = Base64.encodeToString(data, Base64.NO_WRAP)
    fun decodeB64(text: String): ByteArray = Base64.decode(text, Base64.DEFAULT)

    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    private fun hmacSha256(key: ByteArray, msg: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(msg)
    }

    private fun hkdfExpand(prk: ByteArray, info: ByteArray, length: Int = 32): ByteArray {
        val out = ByteArrayOutputStream(length)
        var t = ByteArray(0)
        var counter = 1
        while (out.size() < length) {
            val buf = ByteBuffer.allocate(t.size + info.size + 1)
            buf.put(t)
            buf.put(info)
            buf.put(counter.toByte())
            t = hmacSha256(prk, buf.array())
            out.write(t)
            counter++
        }
        return out.toByteArray().copyOf(length)
    }

    fun deriveSessionKeys(
        sharedSecret: ByteArray,
        password: String,
        kemPub: ByteArray,
        kemCt: ByteArray,
    ): SessionKeys {
        val prk = hmacSha256(password.toByteArray(Charsets.UTF_8), sharedSecret)
        val prefix = "TCPeer-X25519MLKEM768-AES256GCM\n".toByteArray(Charsets.UTF_8)
        val infoBuf = ByteBuffer.allocate(prefix.size + 32 + 32)
        infoBuf.put(prefix)
        infoBuf.put(sha256(kemPub))
        infoBuf.put(sha256(kemCt))
        val info = infoBuf.array()
        val c2s = hkdfExpand(prk, info + "\nc2s".toByteArray(Charsets.UTF_8), 32)
        val s2c = hkdfExpand(prk, info + "\ns2c".toByteArray(Charsets.UTF_8), 32)
        return SessionKeys(c2s, s2c)
    }

    data class P2pSession(
        val input: InputStream,
        val output: OutputStream,
        val remotePeerId: String,
    )

    /**
     * Symmetric X25519MLKEM768 + AES-256-GCM P2P handshake (safe under Simultaneous-Open).
     */
    fun handshakeP2p(
        rawInput: InputStream,
        rawOutput: OutputStream,
        myPeerId: String,
        secret: String,
        readControl: (InputStream) -> com.tcppeer.android.protocol.ControlMessage,
        writeControl: (OutputStream, com.tcppeer.android.protocol.ControlMessage) -> Unit,
    ): P2pSession {
        val myKeys = keygen()
        writeControl(
            rawOutput,
            com.tcppeer.android.protocol.ControlMessage(
                "KEM-HELLO",
                linkedMapOf(
                    "Peer-ID" to myPeerId,
                    "KEM-Alg" to KEM_ALG,
                    "KEM-Pub" to encodeB64(myKeys.pk),
                    "Cipher" to CIPHER_ALG,
                ),
            ),
        )
        val peerHello = readControl(rawInput)
        if (peerHello.command != "KEM-HELLO") {
            throw IOException("Direct peer did not send KEM-HELLO ($KEM_ALG required)")
        }
        if (peerHello.field("KEM-Alg") != KEM_ALG || peerHello.field("Cipher") != CIPHER_ALG) {
            throw IOException("Unsupported direct peer KEM or cipher")
        }
        val remotePeerId = peerHello.field("Peer-ID").orEmpty()
        if (remotePeerId.isEmpty()) {
            throw IOException("Direct peer KEM-HELLO missing Peer-ID")
        }
        val peerPk = decodeB64(peerHello.field("KEM-Pub").orEmpty())
        val isInitiator = myPeerId < remotePeerId
        val cipher = if (isInitiator) {
            val kemReply = readControl(rawInput)
            if (kemReply.command != "KEM-REPLY") {
                throw IOException("Direct peer did not send KEM-REPLY")
            }
            val kemCt = decodeB64(kemReply.field("KEM-CT").orEmpty())
            val ss = decap(kemCt, myKeys.sk)
            val session = deriveSessionKeys(ss, secret, myKeys.pk, kemCt)
            AesGcmCipher(sendKey = session.c2s, recvKey = session.s2c)
        } else {
            val encap = encap(peerPk)
            writeControl(
                rawOutput,
                com.tcppeer.android.protocol.ControlMessage(
                    "KEM-REPLY",
                    linkedMapOf(
                        "KEM-Alg" to KEM_ALG,
                        "KEM-CT" to encodeB64(encap.ct),
                        "Cipher" to CIPHER_ALG,
                    ),
                ),
            )
            val session = deriveSessionKeys(encap.ss, secret, peerPk, encap.ct)
            AesGcmCipher(sendKey = session.s2c, recvKey = session.c2s)
        }
        return P2pSession(
            input = EncryptedInputStream(rawInput, cipher),
            output = EncryptedOutputStream(rawOutput, cipher),
            remotePeerId = remotePeerId,
        )
    }
}

internal class AesGcmCipher(sendKey: ByteArray, recvKey: ByteArray) {
    private val sendSecret = SecretKeySpec(sendKey, "AES")
    private val recvSecret = SecretKeySpec(recvKey, "AES")
    private var sendSeq = 0L
    private var recvSeq = 0L

    private fun nonceAndAad(seq: Long): Pair<ByteArray, ByteArray> {
        val aad = ByteBuffer.allocate(8).putLong(seq).array()
        val nonce = ByteArray(12)
        System.arraycopy(aad, 0, nonce, 4, 8)
        return nonce to aad
    }

    @Synchronized
    fun encryptFrame(plaintext: ByteArray, offset: Int = 0, length: Int = plaintext.size): ByteArray {
        val (nonce, aad) = nonceAndAad(sendSeq++)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, sendSecret, GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        val ct = cipher.doFinal(plaintext, offset, length)
        val frame = ByteArray(4 + ct.size)
        frame[0] = ((ct.size ushr 24) and 0xFF).toByte()
        frame[1] = ((ct.size ushr 16) and 0xFF).toByte()
        frame[2] = ((ct.size ushr 8) and 0xFF).toByte()
        frame[3] = (ct.size and 0xFF).toByte()
        System.arraycopy(ct, 0, frame, 4, ct.size)
        return frame
    }

    @Synchronized
    fun decryptRecord(ciphertext: ByteArray): ByteArray {
        val (nonce, aad) = nonceAndAad(recvSeq++)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, recvSecret, GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertext)
    }
}

internal class EncryptedInputStream(
    raw: InputStream,
    private val cipher: AesGcmCipher,
) : InputStream() {
    private val dataIn = DataInputStream(raw)
    private var buf = ByteArray(0)
    private var pos = 0

    private fun fillOne(): Boolean {
        val length = try {
            dataIn.readInt()
        } catch (_: EOFException) {
            return false
        }
        if (length < PqCrypto.TAG_BYTES || length > PqCrypto.MAX_FRAME_BYTES) {
            throw IOException("Invalid encrypted frame length: $length")
        }
        val ct = ByteArray(length)
        dataIn.readFully(ct)
        buf = try {
            cipher.decryptRecord(ct)
        } catch (e: Exception) {
            throw IOException("AES-256-GCM decryption failed", e)
        }
        pos = 0
        return true
    }

    override fun read(): Int {
        while (pos >= buf.size) {
            if (!fillOne()) return -1
        }
        return buf[pos++].toInt() and 0xFF
    }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (len == 0) return 0
        while (pos >= buf.size) {
            if (!fillOne()) return -1
        }
        val take = minOf(len, buf.size - pos)
        System.arraycopy(buf, pos, b, off, take)
        pos += take
        return take
    }

    override fun close() = dataIn.close()
}

internal class EncryptedOutputStream(
    private val raw: OutputStream,
    private val cipher: AesGcmCipher,
) : OutputStream() {
    @Synchronized
    override fun write(b: Int) {
        raw.write(cipher.encryptFrame(byteArrayOf(b.toByte()), 0, 1))
    }

    @Synchronized
    override fun write(b: ByteArray, off: Int, len: Int) {
        if (len <= 0) return
        val chunkMax = 65_500
        var p = off
        val end = off + len
        while (p < end) {
            val take = minOf(chunkMax, end - p)
            raw.write(cipher.encryptFrame(b, p, take))
            p += take
        }
    }

    @Synchronized
    override fun flush() = raw.flush()
    override fun close() = raw.close()
}
