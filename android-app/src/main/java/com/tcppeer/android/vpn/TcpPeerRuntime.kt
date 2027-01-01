package com.tcppeer.android.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

enum class ConnectionStatus(val label: String) {
    DISCONNECTED("Disconnected"),
    CONNECTING("Connecting"),
    COORDINATOR_ONLY("Coordinator Only"),
    TCP6_DIRECT("TCP6 Direct"),
    TCP4_DIRECT("TCP4 Direct"),
    NO_DIRECT_CONNECTION("No Direct Connection"),
}

data class NetworkDevice(
    val peerId: String,
    val displayName: String,
    val online: Boolean,
    val role: String,
    val platform: String,
    val transport: String,
    val ipv4: String,
    val ipv6: String,
    val overlayIpv4: String,
    val overlayIpv6: String,
    val connectedUsing: String = "-",
    val port: Int = 7444,
    val ipv4Port: Int? = null,
    val ipv6Port: Int? = null,
)

data class TppPingRequest(val peerId: String)

data class TppPingSample(val timestampMillis: Long, val latencyMillis: Double?)

data class VpnRuntimeState(
    val status: ConnectionStatus = ConnectionStatus.DISCONNECTED,
    val endpoint: String = "-",
    val overlayIpv4: String = "-",
    val overlayIpv6: String = "-",
    val rxBytes: Long = 0,
    val txBytes: Long = 0,
    val connectedAtMillis: Long? = null,
    val detail: String = "Ready to connect to your PeerNet.",
    val devices: List<NetworkDevice> = emptyList(),
    val activePingPeerId: String? = null,
    val pingStartedAtMillis: Long? = null,
    val pingSampleCount: Long = 0,
    val pingSamples: List<TppPingSample> = emptyList(),
)

object TcpPeerRuntime {
    private val mutableState = MutableStateFlow(VpnRuntimeState())
    val state: StateFlow<VpnRuntimeState> = mutableState.asStateFlow()
    private val mutableServiceActive = MutableStateFlow(false)
    val serviceActive: StateFlow<Boolean> = mutableServiceActive.asStateFlow()
    private val mutablePingTarget = MutableStateFlow<TppPingRequest?>(null)
    val pingTarget: StateFlow<TppPingRequest?> = mutablePingTarget.asStateFlow()

    fun update(transform: (VpnRuntimeState) -> VpnRuntimeState) {
        mutableState.update(transform)
    }

    fun replace(value: VpnRuntimeState) {
        mutableState.value = value
    }

    fun setServiceActive(active: Boolean) {
        mutableServiceActive.value = active
    }

    fun startContinuousPing(peerId: String) {
        update { it.copy(
            activePingPeerId = peerId,
            pingStartedAtMillis = System.currentTimeMillis(),
            pingSampleCount = 0,
            pingSamples = emptyList(),
        ) }
        mutablePingTarget.value = TppPingRequest(peerId)
    }

    fun stopContinuousPing() {
        mutablePingTarget.value = null
        update { it.copy(
            activePingPeerId = null,
            pingStartedAtMillis = null,
            pingSampleCount = 0,
            pingSamples = emptyList(),
        ) }
    }

    fun recordPing(peerId: String, latencyMillis: Double?) {
        update { state ->
            if (state.activePingPeerId != peerId) state else state.copy(
                pingSampleCount = state.pingSampleCount + 1,
                pingSamples = (state.pingSamples + TppPingSample(
                    System.currentTimeMillis(), latencyMillis,
                )).takeLast(60),
            )
        }
    }
}
