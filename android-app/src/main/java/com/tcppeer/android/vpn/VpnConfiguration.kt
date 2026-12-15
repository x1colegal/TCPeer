package com.tcppeer.android.vpn

import android.content.Context
import android.os.Build
import android.provider.Settings
import androidx.core.content.edit
import java.util.UUID

enum class AppThemeMode(val storageValue: String, val label: String) {
    LIGHT("light", "Light"),
    DARK("dark", "Dark"),
    PURE_BLACK("pure_black", "Pure Black");

    companion object {
        fun fromStorage(value: String?): AppThemeMode = entries.firstOrNull { it.storageValue == value } ?: DARK
    }
}

enum class AppMaterialColor(
    val storageValue: String,
    val label: String,
) {
    BLUE("blue", "Blue"),
    INDIGO("indigo", "Indigo"),
    VIOLET("violet", "Violet"),
    PURPLE("purple", "Purple"),
    PINK("pink", "Pink"),
    GREEN("green", "Green"),
    TEAL("teal", "Teal"),
    CYAN("cyan", "Cyan"),
    RED("red", "Red"),
    ORANGE("orange", "Orange"),
    AMBER("amber", "Amber"),
    YELLOW("yellow", "Yellow"),
    LIME("lime", "Lime"),
    BROWN("brown", "Brown"),
    GRAY("gray", "Gray"),
    ROSE("rose", "Rose");

    companion object {
        fun fromStorage(value: String?): AppMaterialColor =
            entries.firstOrNull { it.storageValue == value } ?: BLUE
    }
}

data class VpnConfiguration(
    val coordinatorAddress: String = "",
    val useCoordinatorIps: Boolean = false,
    val coordinatorIpv4: String = "",
    val coordinatorIpv6: String = "",
    val coordinatorPort: Int = 7443,
    val network: String = "home",
    val peerId: String = "android",
    val deviceName: String = "Android device",
    val automaticDeviceName: Boolean = true,
    val secret: String = "",
    val useExitNode: Boolean = true,
    val blockVpnBypass: Boolean = true,
    val targetPeerId: String = "main-server",
    val directPort: Int = 7444,
    val mtu: Int = 1400,
    val appTheme: AppThemeMode = AppThemeMode.DARK,
    val materialColor: AppMaterialColor = AppMaterialColor.BLUE,
) {
    fun validate() {
        if (useCoordinatorIps) {
            val v4 = coordinatorIpv4.trim()
            val v6 = coordinatorIpv6.trim().removeSurrounding("[", "]")
            require(v4.isNotEmpty() || v6.isNotEmpty()) {
                "Enter at least one Coordinator IPv4 or IPv6 address"
            }
            if (v4.isNotEmpty()) {
                require(isValidIpv4Literal(v4)) { "Coordinator IPv4 must be a valid IPv4 address" }
            }
            if (v6.isNotEmpty()) {
                require(isValidIpv6Literal(v6)) { "Coordinator IPv6 must be a valid IPv6 address" }
            }
        } else {
            val host = coordinatorAddress.trim()
            require(host.isNotBlank()) { "Coordinator DNS name is required" }
            require("://" !in host) { "Coordinator address must not be a URL" }
            val stripped = host.removeSurrounding("[", "]")
            require(!isValidIpv4Literal(stripped) && !isValidIpv6Literal(stripped)) {
                "Coordinator DNS field only accepts a hostname; enable Use IPv4/IPv6 Coordinator Addresses for IPs"
            }
        }
        require(coordinatorPort in 1..65535) { "Coordinator port must be between 1 and 65535" }
        require(network.isNotBlank() && network.all { it.code in 1..127 }) { "Network must be ASCII" }
        require(peerId.isNotBlank() && peerId.all { it.code in 1..127 }) { "Peer ID must be ASCII" }
        require(deviceName.length in 1..64 && deviceName.all { it.code in 32..126 }) {
            "Device name must contain 1-64 printable ASCII characters"
        }
        require(secret.all { it.code in 0..127 }) { "Secret must be ASCII" }
        require(targetPeerId.isNotBlank() && targetPeerId.all { it.code in 1..127 }) {
            "Server or exit node peer ID must be ASCII"
        }
        require(directPort in 1..65535) { "Direct port must be between 1 and 65535" }
        require(mtu in 1280..65535) { "Dual-stack MTU must be between 1280 and 65535" }
    }

    companion object {
        private val IPV4_PATTERN = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

        fun isValidIpv4Literal(value: String): Boolean {
            if (!IPV4_PATTERN.matches(value)) return false
            return value.split('.').all { it.toIntOrNull()?.let { n -> n in 0..255 } == true }
        }

        fun isValidIpv6Literal(value: String): Boolean {
            if (':' !in value || !value.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }) {
                return false
            }
            return runCatching {
                java.net.InetAddress.getByName(value) is java.net.Inet6Address
            }.getOrDefault(false)
        }
    }
}

class ConfigurationStore(private val context: Context) {
    private val preferences = context.getSharedPreferences("tcppeer", Context.MODE_PRIVATE)

    private fun stablePeerId(): String {
        preferences.getString("peer_id", null)?.takeIf { it.isNotBlank() }?.let { return it }
        val generated = "android-${UUID.randomUUID().toString().take(12)}"
        preferences.edit(commit = true) { putString("peer_id", generated) }
        return generated
    }

    private fun defaultDeviceName(): String = (
        Settings.Global.getString(context.contentResolver, "device_name")
            ?: Settings.Secure.getString(context.contentResolver, "bluetooth_name")
            ?: Build.MODEL
    )
        .filter { it.code in 32..126 }
        .trim()
        .take(64)
        .ifBlank { "Android device" }

    fun automaticDeviceName(): String = defaultDeviceName()

    fun load(): VpnConfiguration = VpnConfiguration(
        coordinatorAddress = preferences.getString("coordinator_address", "") ?: "",
        useCoordinatorIps = preferences.getBoolean("use_coordinator_ips", false),
        coordinatorIpv4 = preferences.getString("coordinator_ipv4", "") ?: "",
        coordinatorIpv6 = preferences.getString("coordinator_ipv6", "") ?: "",
        coordinatorPort = preferences.getInt("coordinator_port", 7443),
        network = preferences.getString("network", "home") ?: "home",
        peerId = stablePeerId(),
        automaticDeviceName = preferences.getBoolean("automatic_device_name", true),
        deviceName = if (preferences.getBoolean("automatic_device_name", true)) {
            defaultDeviceName()
        } else {
            preferences.getString("device_name", null)?.takeIf { it.isNotBlank() }
                ?: defaultDeviceName()
        },
        secret = preferences.getString("secret", "") ?: "",
        useExitNode = preferences.getBoolean("use_exit_node", true),
        blockVpnBypass = preferences.getBoolean("block_vpn_bypass", true),
        targetPeerId = preferences.getString("target_peer_id", "main-server") ?: "main-server",
        directPort = preferences.getInt("direct_port", 7444),
        mtu = preferences.getInt("mtu", 1400),
        appTheme = AppThemeMode.fromStorage(preferences.getString("app_theme", AppThemeMode.DARK.storageValue)),
        materialColor = AppMaterialColor.fromStorage(
            preferences.getString("material_color", AppMaterialColor.BLUE.storageValue),
        ),
    )

    fun save(value: VpnConfiguration) {
        value.validate()
        preferences.edit {
            putString("coordinator_address", value.coordinatorAddress)
            putBoolean("use_coordinator_ips", value.useCoordinatorIps)
            putString("coordinator_ipv4", value.coordinatorIpv4)
            putString("coordinator_ipv6", value.coordinatorIpv6)
            putInt("coordinator_port", value.coordinatorPort)
            putString("network", value.network)
            putString("peer_id", value.peerId)
            putString("device_name", value.deviceName)
            putBoolean("automatic_device_name", value.automaticDeviceName)
            putString("secret", value.secret)
            putBoolean("use_exit_node", value.useExitNode)
            putBoolean("block_vpn_bypass", value.blockVpnBypass)
            putString("target_peer_id", value.targetPeerId)
            putInt("direct_port", value.directPort)
            putInt("mtu", value.mtu)
            putBoolean("route_all_traffic", value.useExitNode)
            putString("app_theme", value.appTheme.storageValue)
            putString("material_color", value.materialColor.storageValue)
        }
    }

    fun slaacInterfaceId(): Long {
        val stored = preferences.getLong("slaac_interface_id", 0L)
        if (stored != 0L) return stored
        var generated = kotlin.random.Random.nextLong()
        if (generated == 0L) generated = 1L
        generated = generated and (1L shl 57).inv()
        preferences.edit { putLong("slaac_interface_id", generated) }
        return generated
    }
}
