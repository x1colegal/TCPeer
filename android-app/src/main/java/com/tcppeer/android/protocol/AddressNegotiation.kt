package com.tcppeer.android.protocol

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

data class Ipv4AddressAssignment(
    val ipv4: Inet4Address,
    val ipv4PrefixLength: Int,
    val ipv4Gateway: Inet4Address,
    val dnsIpv4: List<Inet4Address>,
    val defaultRoute: Boolean,
)

data class Ipv6AddressAssignment(
    val ipv6: Inet6Address,
    val ipv6PrefixLength: Int,
    val ipv6Gateway: Inet6Address,
    val ipv6Prefix: Inet6Address,
    val dnsIpv6: List<Inet6Address>,
    val defaultRoute: Boolean,
)

data class PeerAddressAssignment(
    val ipv4: Inet4Address,
    val ipv4PrefixLength: Int,
    val ipv4Gateway: Inet4Address,
    val ipv6: Inet6Address,
    val ipv6PrefixLength: Int,
    val ipv6Gateway: Inet6Address,
    val ipv6Prefix: Inet6Address,
    val dnsIpv4: List<Inet4Address>,
    val dnsIpv6: List<Inet6Address>,
    val defaultRoute: Boolean,
) {
    val dns: List<InetAddress> get() = dnsIpv4 + dnsIpv6
}

object AddressNegotiation {
    const val TPAP_PROTOCOL_VERSION = "TPAP/1"

    fun encodeTpapGetIpv4(
        peerId: String,
        mode: String = "initial",
        currentIpv4: String? = null,
    ): ByteArray {
        val fields = linkedMapOf(
            "Protocol" to TPAP_PROTOCOL_VERSION,
            "IP-Protocol" to "IPv4",
            "Peer-ID" to peerId,
            "Mode" to mode,
        )
        if (!currentIpv4.isNullOrBlank()) {
            fields["Current-IPv4"] = currentIpv4
        }
        return ControlMessage("TPAP-GET", fields).encode()
    }

    fun encodeTpapGetIpv6(
        peerId: String,
        mode: String = "initial",
        currentIpv6: String? = null,
    ): ByteArray {
        val fields = linkedMapOf(
            "Protocol" to TPAP_PROTOCOL_VERSION,
            "IP-Protocol" to "IPv6",
            "Peer-ID" to peerId,
            "Mode" to mode,
        )
        if (!currentIpv6.isNullOrBlank()) {
            fields["Current-IPv6"] = currentIpv6
        }
        return ControlMessage("TPAP-GET", fields).encode()
    }

    fun encodeAddrReq(peerId: String): ByteArray =
        encodeTpapGetIpv6(peerId, mode = "initial") + encodeTpapGetIpv4(peerId, mode = "initial")

    fun encodeGetAddr(
        peerId: String,
        currentIpv4: String? = null,
        currentIpv6: String? = null,
    ): ByteArray =
        encodeTpapGetIpv6(peerId, mode = "refresh", currentIpv6 = currentIpv6) +
            encodeTpapGetIpv4(peerId, mode = "refresh", currentIpv4 = currentIpv4)

    fun parseTpapReplyIpv4(message: ControlMessage): Ipv4AddressAssignment {
        if (message.command != "TPAP-REPLY" || message.field("IP-Protocol")?.trim()?.lowercase() != "ipv4") {
            throw ProtocolException("Expected TPAP-REPLY IPv4, got ${message.command} (${message.field("IP-Protocol")})")
        }
        val (ipv4, ipv4PrefixLength) = parseIpv4Cidr(message.field("IPv4"))
        val ipv4Gateway = parseIpv4(message.field("IPv4-Gateway"), "IPv4-Gateway")
        val dnsIpv4 = parseCsvAddresses(message.field("DNS-IPv4")).map {
            it as? Inet4Address ?: throw ProtocolException("Expected IPv4 DNS address")
        }
        val defaultRoute = (message.field("Default-Route") ?: "yes")
            .trim()
            .lowercase() in setOf("yes", "true", "1")
        return Ipv4AddressAssignment(
            ipv4 = ipv4,
            ipv4PrefixLength = ipv4PrefixLength,
            ipv4Gateway = ipv4Gateway,
            dnsIpv4 = dnsIpv4,
            defaultRoute = defaultRoute,
        )
    }

    fun parseTpapReplyIpv6(message: ControlMessage): Ipv6AddressAssignment {
        if (message.command != "TPAP-REPLY" || message.field("IP-Protocol")?.trim()?.lowercase() != "ipv6") {
            throw ProtocolException("Expected TPAP-REPLY IPv6, got ${message.command} (${message.field("IP-Protocol")})")
        }
        val (ipv6, ipv6PrefixLength) = parseIpv6Cidr(message.field("IPv6"))
        val ipv6Gateway = parseIpv6(message.field("IPv6-Gateway"), "IPv6-Gateway")
        val ipv6Prefix = message.field("IPv6-Prefix")?.let { raw ->
            parseIpv6Cidr(raw).first
        } ?: networkPrefix6(ipv6, ipv6PrefixLength)
        val dnsIpv6 = parseCsvAddresses(message.field("DNS-IPv6")).map {
            it as? Inet6Address ?: throw ProtocolException("Expected IPv6 DNS address")
        }
        val defaultRoute = (message.field("Default-Route") ?: "yes")
            .trim()
            .lowercase() in setOf("yes", "true", "1")
        return Ipv6AddressAssignment(
            ipv6 = ipv6,
            ipv6PrefixLength = ipv6PrefixLength,
            ipv6Gateway = ipv6Gateway,
            ipv6Prefix = ipv6Prefix,
            dnsIpv6 = dnsIpv6,
            defaultRoute = defaultRoute,
        )
    }

    fun combineTpapAssignments(
        v4: Ipv4AddressAssignment,
        v6: Ipv6AddressAssignment,
    ): PeerAddressAssignment = PeerAddressAssignment(
        ipv4 = v4.ipv4,
        ipv4PrefixLength = v4.ipv4PrefixLength,
        ipv4Gateway = v4.ipv4Gateway,
        ipv6 = v6.ipv6,
        ipv6PrefixLength = v6.ipv6PrefixLength,
        ipv6Gateway = v6.ipv6Gateway,
        ipv6Prefix = v6.ipv6Prefix,
        dnsIpv4 = v4.dnsIpv4,
        dnsIpv6 = v6.dnsIpv6,
        defaultRoute = v4.defaultRoute && v6.defaultRoute,
    )

    fun mergeTpapIpv4(
        existing: PeerAddressAssignment,
        v4: Ipv4AddressAssignment,
    ): PeerAddressAssignment = existing.copy(
        ipv4 = v4.ipv4,
        ipv4PrefixLength = v4.ipv4PrefixLength,
        ipv4Gateway = v4.ipv4Gateway,
        dnsIpv4 = v4.dnsIpv4,
        defaultRoute = v4.defaultRoute,
    )

    fun mergeTpapIpv6(
        existing: PeerAddressAssignment,
        v6: Ipv6AddressAssignment,
    ): PeerAddressAssignment = existing.copy(
        ipv6 = v6.ipv6,
        ipv6PrefixLength = v6.ipv6PrefixLength,
        ipv6Gateway = v6.ipv6Gateway,
        ipv6Prefix = v6.ipv6Prefix,
        dnsIpv6 = v6.dnsIpv6,
        defaultRoute = v6.defaultRoute,
    )

    private fun parseIpv4(raw: String?, fieldName: String): Inet4Address {
        val text = raw?.trim().orEmpty()
        if (text.isEmpty()) throw ProtocolException("Missing $fieldName in ADDR-INFO")
        return InetAddress.getByName(text) as? Inet4Address
            ?: throw ProtocolException("Invalid IPv4 $fieldName in ADDR-INFO")
    }

    private fun parseIpv6(raw: String?, fieldName: String): Inet6Address {
        val text = raw?.trim().orEmpty()
        if (text.isEmpty()) throw ProtocolException("Missing $fieldName in ADDR-INFO")
        return InetAddress.getByName(text) as? Inet6Address
            ?: throw ProtocolException("Invalid IPv6 $fieldName in ADDR-INFO")
    }

    private fun parseIpv4Cidr(raw: String?): Pair<Inet4Address, Int> {
        val parts = raw?.trim().orEmpty().split('/')
        if (parts.size != 2) throw ProtocolException("Invalid IPv4 CIDR in ADDR-INFO")
        val addr = parseIpv4(parts[0], "IPv4")
        val prefix = parts[1].toIntOrNull()?.takeIf { it in 0..32 }
            ?: throw ProtocolException("Invalid IPv4 prefix length in ADDR-INFO")
        return addr to prefix
    }

    private fun parseIpv6Cidr(raw: String?): Pair<Inet6Address, Int> {
        val parts = raw?.trim().orEmpty().split('/')
        if (parts.size != 2) throw ProtocolException("Invalid IPv6 CIDR in ADDR-INFO")
        val addr = parseIpv6(parts[0], "IPv6")
        val prefix = parts[1].toIntOrNull()?.takeIf { it in 0..128 }
            ?: throw ProtocolException("Invalid IPv6 prefix length in ADDR-INFO")
        return addr to prefix
    }

    private fun parseCsvAddresses(raw: String?): List<InetAddress> =
        raw?.split(',')
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            ?.map { InetAddress.getByName(it) }
            ?: emptyList()

    fun networkPrefix6(address: Inet6Address, prefixLength: Int): Inet6Address {
        val bytes = address.address.copyOf()
        for (bit in prefixLength until 128) {
            bytes[bit / 8] = (bytes[bit / 8].toInt() and (1 shl (7 - (bit % 8))).inv()).toByte()
        }
        return InetAddress.getByAddress(bytes) as Inet6Address
    }

    fun mergeSecondaryAddresses(
        primary: PeerAddressAssignment,
        secondaries: Collection<PeerAddressAssignment>,
    ): Pair<List<Pair<Inet4Address, Int>>, List<Pair<Inet6Address, Int>>> {
        val v4 = mutableListOf(primary.ipv4 to primary.ipv4PrefixLength)
        val v6 = mutableListOf(primary.ipv6 to primary.ipv6PrefixLength)
        secondaries.forEach { sec ->
            if (v4.none { it.first == sec.ipv4 && it.second == sec.ipv4PrefixLength }) {
                v4.add(sec.ipv4 to sec.ipv4PrefixLength)
            }
            if (v6.none { it.first == sec.ipv6 && it.second == sec.ipv6PrefixLength }) {
                v6.add(sec.ipv6 to sec.ipv6PrefixLength)
            }
        }
        return v4 to v6
    }
}
