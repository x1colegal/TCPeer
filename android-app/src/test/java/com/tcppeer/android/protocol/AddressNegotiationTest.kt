package com.tcppeer.android.protocol

import java.net.Inet6Address
import java.net.InetAddress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AddressNegotiationTest {
    @Test
    fun parsesTpapRepliesAndDetectsOutOfSubnetIpv6() {
        val msgV4 = ControlMessage(
            "TPAP-REPLY",
            mapOf(
                "Protocol" to "TPAP/1",
                "IP-Protocol" to "IPv4",
                "Reason" to "initial",
                "IPv4" to "10.50.0.42/24",
                "IPv4-Gateway" to "10.50.0.1",
                "DNS-IPv4" to "1.1.1.1",
                "Default-Route" to "yes",
            ),
        )
        val msgV6 = ControlMessage(
            "TPAP-REPLY",
            mapOf(
                "Protocol" to "TPAP/1",
                "IP-Protocol" to "IPv6",
                "Reason" to "initial",
                "IPv6" to "2001:f00d:beef:7f00:1234:5678:9abc:def0/64",
                "IPv6-Gateway" to "2001:f00d:beef:7f00::1",
                "IPv6-Prefix" to "2001:f00d:beef:7f00::/64",
                "DNS-IPv6" to "2606:4700:4700::1111",
                "Default-Route" to "yes",
            ),
        )

        val assignment = AddressNegotiation.combineTpapAssignments(
            AddressNegotiation.parseTpapReplyIpv4(msgV4),
            AddressNegotiation.parseTpapReplyIpv6(msgV6),
        )
        assertEquals("10.50.0.42", assignment.ipv4.hostAddress)
        assertEquals(24, assignment.ipv4PrefixLength)
        assertEquals("2001:f00d:beef:7f00:1234:5678:9abc:def0", assignment.ipv6.hostAddress)
        assertEquals(64, assignment.ipv6PrefixLength)
        assertTrue(assignment.defaultRoute)

        val inSubnet = InetAddress.getByName("2001:f00d:beef:7f00::99") as Inet6Address
        val outOfSubnet = InetAddress.getByName("2001:db8:2::2") as Inet6Address
        assertEquals(assignment.ipv6Prefix, AddressNegotiation.networkPrefix6(inSubnet, 64))
        assertNotEquals(assignment.ipv6Prefix, AddressNegotiation.networkPrefix6(outOfSubnet, 64))
    }

    @Test
    fun encodesTpapGetFrames() {
        val req = AddressNegotiation.encodeAddrReq("phone-1").toString(Charsets.US_ASCII)
        val refresh = AddressNegotiation.encodeGetAddr("phone-1", "10.50.0.42/24", "2001:db8::42/64")
            .toString(Charsets.US_ASCII)
        assertTrue(req.contains("TPCP/2 TPAP-GET\r\n"))
        assertTrue(req.contains("IP-Protocol: IPv4\r\n"))
        assertTrue(req.contains("IP-Protocol: IPv6\r\n"))
        assertTrue(req.indexOf("IP-Protocol: IPv6\r\n") < req.indexOf("IP-Protocol: IPv4\r\n"))
        assertTrue(req.contains("Protocol: TPAP/1\r\n"))
        assertTrue(req.contains("Peer-ID: phone-1\r\n"))
        assertTrue(req.contains("Mode: initial\r\n"))
        assertTrue(refresh.contains("Mode: refresh\r\n"))
        assertTrue(refresh.contains("Current-IPv4: 10.50.0.42/24\r\n"))
        assertFalse(req == refresh)
    }

    @Test
    fun mergesSecondaryExitNodeAddressesWithoutDeletingOrDuplicatingPrimary() {
        val primary = AddressNegotiation.combineTpapAssignments(
            AddressNegotiation.parseTpapReplyIpv4(
                ControlMessage(
                    "TPAP-REPLY",
                    mapOf(
                        "IP-Protocol" to "IPv4",
                        "IPv4" to "10.50.0.10/24",
                        "IPv4-Gateway" to "10.50.0.1",
                        "Default-Route" to "yes",
                    ),
                ),
            ),
            AddressNegotiation.parseTpapReplyIpv6(
                ControlMessage(
                    "TPAP-REPLY",
                    mapOf(
                        "IP-Protocol" to "IPv6",
                        "IPv6" to "2001:f00d:beef:7f00::10/64",
                        "IPv6-Gateway" to "2001:f00d:beef:7f00::1",
                        "Default-Route" to "yes",
                    ),
                ),
            ),
        )
        val secondary = AddressNegotiation.combineTpapAssignments(
            AddressNegotiation.parseTpapReplyIpv4(
                ControlMessage(
                    "TPAP-REPLY",
                    mapOf(
                        "IP-Protocol" to "IPv4",
                        "IPv4" to "10.60.0.22/24",
                        "IPv4-Gateway" to "10.60.0.1",
                        "Default-Route" to "yes",
                    ),
                ),
            ),
            AddressNegotiation.parseTpapReplyIpv6(
                ControlMessage(
                    "TPAP-REPLY",
                    mapOf(
                        "IP-Protocol" to "IPv6",
                        "IPv6" to "2001:db8:2::22/64",
                        "IPv6-Gateway" to "2001:db8:2::1",
                        "Default-Route" to "yes",
                    ),
                ),
            ),
        )

        val (v4List, v6List) = AddressNegotiation.mergeSecondaryAddresses(
            primary,
            listOf(secondary, primary),
        )
        assertEquals(2, v4List.size)
        assertEquals("10.50.0.10", v4List[0].first.hostAddress)
        assertEquals("10.60.0.22", v4List[1].first.hostAddress)
        assertEquals(2, v6List.size)
        assertEquals(InetAddress.getByName("2001:f00d:beef:7f00::10"), v6List[0].first)
        assertEquals(InetAddress.getByName("2001:db8:2::22"), v6List[1].first)
    }
}
