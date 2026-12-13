package com.tcppeer.android.protocol

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TcpPeerProtocolTest {
    private class WriteCountingOutput : ByteArrayOutputStream() {
        var writes = 0

        override fun write(bytes: ByteArray, offset: Int, length: Int) {
            writes++
            super.write(bytes, offset, length)
        }
    }

    @Test
    fun controlIsAsciiCleartext() {
        val encoded = ControlMessage("AUTH", linkedMapOf(
            "Network" to "home",
            "Peer-ID" to "android",
        )).encode()
        val text = encoded.toString(Charsets.US_ASCII)
        assertFalse(text.contains("Secret:"))
        assertTrue(text.endsWith("\r\n\r\n"))
        assertEquals("android", TcpPeerProtocol.readControl(ByteArrayInputStream(encoded)).field("Peer-ID"))
    }

    @Test
    fun authProofDoesNotExposeSecret() {
        val proof = AuthProof.create("visible-secret", "home", "android", "abc123")
        assertEquals(64, proof.length)
        assertFalse(proof.contains("visible-secret"))
        assertEquals(proof, AuthProof.create("visible-secret", "home", "android", "abc123"))
        assertTrue(AuthProof.verify("visible-secret", "home", "android", "abc123", proof))
        assertFalse(AuthProof.verify("wrong-secret", "home", "android", "abc123", proof))
    }

    @Test
    fun binaryIpv4AndIpv6RoundTrip() {
        listOf(4, 6).forEach { version ->
            val packet = ByteArray(64).also {
                it[0] = if (version == 4) 0x45 else 0x60
                if (version == 4) {
                    it[2] = 0
                    it[3] = 64
                } else {
                    it[4] = 0
                    it[5] = 24
                }
            }
            val output = ByteArrayOutputStream()
            TcpPeerProtocol.writeData(output, packet)
            assertArrayEquals(packet, TcpPeerProtocol.readData(ByteArrayInputStream(output.toByteArray())))
        }
    }

    @Test
    fun rawIpPacketUsesOneOutputWrite() {
        val packet = ByteArray(1_400).also {
            it[0] = 0x60
            it[4] = 0x05
            it[5] = 0x50
        }
        val output = WriteCountingOutput()
        TcpPeerProtocol.writeData(output, packet)
        assertEquals(1, output.writes)
        assertArrayEquals(packet, TcpPeerProtocol.readData(ByteArrayInputStream(output.toByteArray())))
    }

    @Test
    fun trailingTunBytesCannotDesynchronizeRawIpStream() {
        val padded = ByteArray(80).also {
            it[0] = 0x60
            it[4] = 0
            it[5] = 24
        }
        val output = ByteArrayOutputStream()
        TcpPeerProtocol.writeData(output, padded)
        assertArrayEquals(padded.copyOf(64), output.toByteArray())
        assertArrayEquals(padded.copyOf(64), TcpPeerProtocol.readData(ByteArrayInputStream(output.toByteArray())))
    }

    @Test
    fun topLevelTpcpKeepaliveIsAnsweredAndSkipped() {
        val packet = ByteArray(40).also { it[0] = 0x60 }
        val stream = ByteArrayOutputStream().also {
            TcpPeerProtocol.writeDataPlaneControl(it, "KEEPALIVE")
            TcpPeerProtocol.writeData(it, packet)
        }
        val replies = ByteArrayOutputStream()
        assertArrayEquals(packet, TcpPeerProtocol.readData(ByteArrayInputStream(stream.toByteArray()), replies))
        val wire = stream.toByteArray()
        val controlLength = "TPCP/2 KEEPALIVE\r\n\r\n".toByteArray(Charsets.US_ASCII).size
        assertEquals(0x60, wire[controlLength].toInt() and 0xff)
        assertTrue(replies.toString(Charsets.US_ASCII.name()).contains("TPCP/2 PONG"))
    }

    @Test
    fun tppPingIsAnsweredInsideTpcp() {
        val packet = ByteArray(40).also { it[0] = 0x60 }
        val stream = ByteArrayOutputStream().also {
            TcpPeerProtocol.writeTppControl(it, "TPP-PING", 42, 123456789)
            TcpPeerProtocol.writeData(it, packet)
        }
        val replies = ByteArrayOutputStream()
        val received = mutableListOf<Triple<String, Long, Long>>()
        assertArrayEquals(packet, TcpPeerProtocol.readData(
            ByteArrayInputStream(stream.toByteArray()), replies, tpp = { command, identifier, timestamp ->
                received += Triple(command, identifier, timestamp)
            },
        ))
        assertEquals(listOf(Triple("TPP-PING", 42L, 123456789L)), received)
        assertEquals(
            "TPCP/2 TPP-PONG\r\nIdentifier: 42\r\nTimestamp-Ns: 123456789\r\n\r\n",
            replies.toString(Charsets.US_ASCII.name()),
        )
    }

    @Test
    fun linkLocalIpv6IsNotUsable() {
        assertFalse(TransportPolicy.isUsableIpv6(InetAddress.getByName("fe80::1")))
        assertTrue(TransportPolicy.isUsableIpv6(InetAddress.getByName("2001:db8::1")))
        assertTrue(TransportPolicy.isUsableIpv6(InetAddress.getByName("fd00::1")))
        assertFalse(TransportPolicy.isPublicIpv6(InetAddress.getByName("fd00::1")))
        assertTrue(TransportPolicy.isPublicIpv6(InetAddress.getByName("2001:db8::1")))
        assertEquals(DirectFamily.IPV4, TransportPolicy.choosePublic("fd00::1", "2001:db8::2"))
        assertEquals(DirectFamily.IPV6, TransportPolicy.choosePublic("2001:db8::1", "2001:db8::2"))
    }

    @Test
    fun addrReqAndGetAddrAreTpcpControlFrames() {
        val req = AddressNegotiation.encodeAddrReq("s24").toString(Charsets.US_ASCII)
        val get = AddressNegotiation.encodeGetAddr("s24").toString(Charsets.US_ASCII)
        assertTrue(req.startsWith("TPCP/2 ADDR-REQ\r\n"))
        assertTrue(get.startsWith("TPCP/2 GET-ADDR\r\n"))
    }

    @Test
    fun coordinatorAddressAcceptsDnsName() {
        val addresses = TransportPolicy.resolveTcpAddresses("localhost")
        assertTrue(addresses.isNotEmpty())
    }

    @Test
    fun coordinatorAddressAcceptsBracketedIpv6() {
        val addresses = TransportPolicy.resolveTcpAddresses("[::1]")
        assertTrue(addresses.any { it.hostAddress?.contains(':') == true })
    }

    @Test
    fun activeNetworkAddressesExcludeStaleInterfaces() {
        val currentIpv4 = InetAddress.getByName("192.0.2.20")
        val currentIpv6 = InetAddress.getByName("2001:db8::20")
        val (ipv4, ipv6) = TransportPolicy.localAddresses(listOf(currentIpv4, currentIpv6))
        assertEquals(listOf(currentIpv4), ipv4)
        assertEquals(listOf(currentIpv6), ipv6)
    }
}
