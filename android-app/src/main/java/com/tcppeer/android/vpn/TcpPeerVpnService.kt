package com.tcppeer.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.tcppeer.android.MainActivity
import com.tcppeer.android.R
import com.tcppeer.android.crypto.AesGcmCipher
import com.tcppeer.android.crypto.EncryptedInputStream
import com.tcppeer.android.crypto.EncryptedOutputStream
import com.tcppeer.android.crypto.PqCrypto
import com.tcppeer.android.protocol.AddressNegotiation
import com.tcppeer.android.protocol.EdmPredictor
import java.security.MessageDigest
import com.tcppeer.android.protocol.ControlMessage
import com.tcppeer.android.protocol.DirectFamily
import com.tcppeer.android.protocol.ProtocolException
import com.tcppeer.android.protocol.TcpPeerProtocol
import com.tcppeer.android.protocol.TransportPolicy
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.io.Closeable
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.FileDescriptor
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ConnectException
import java.net.Socket
import java.net.ServerSocket
import java.net.SocketTimeoutException
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.ConcurrentHashMap
import kotlin.random.Random

private data class PublicEndpoint(val address: String, val port: Int)
private data class RoutePrefix(val address: ByteArray, val prefixLength: Int)
private data class TunStreams(
    val input: FileInputStream,
    val output: FileOutputStream,
)

private class TunPacketSink(@Volatile var output: FileOutputStream) {
    private val outputLock = Any()
    private val packets = Channel<ByteArray>(capacity = 2048)

    fun replaceOutput(newOutput: FileOutputStream) {
        synchronized(outputLock) {
            output = newOutput
        }
    }

    // Direct-socket readers must never block on a TUN write. A blocked
    // FileOutputStream.write() would stall raw IP and TPCP for that peer.
    fun offer(packet: ByteArray, length: Int = packet.size): Boolean =
        packets.trySend(packet.copyOf(length)).isSuccess

    suspend fun consume() {
        for (packet in packets) {
            synchronized(outputLock) {
                val target = output
                try {
                    target.write(packet)
                } catch (error: java.io.IOException) {
                    if (output === target) throw error
                }
            }
        }
    }

    fun close() = packets.close()
}

class TcpPeerVpnService : VpnService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var connectionJob: Job? = null
    private var coordinatorSocket: Socket? = null
    @Volatile private var activeCoordinatorOutput: java.io.OutputStream? = null
    private var directSocket: Socket? = null
    @Volatile private var activePrimaryTunToPeer: Job? = null
    private val byeAckSignals = ConcurrentHashMap<String, CompletableDeferred<Unit>>()
    private val cleanByeSockets: MutableSet<Socket> =
        Collections.newSetFromMap(ConcurrentHashMap<Socket, Boolean>())
    private val meshSockets = ConcurrentHashMap<String, Socket>()
    private val meshSocketKeys = ConcurrentHashMap<String, String>()
    private val meshEndpoints = ConcurrentHashMap<String, String>()
    private val meshPeerByEndpoint = ConcurrentHashMap<String, String>()
    private val meshCommitted: MutableSet<String> =
        Collections.newSetFromMap(ConcurrentHashMap<String, Boolean>())
    private val meshAdoptionLock = Any()
    private val meshConnecting: MutableSet<String> =
        Collections.newSetFromMap(ConcurrentHashMap<String, Boolean>())
    private val meshPunchActive: MutableSet<String> =
        Collections.newSetFromMap(ConcurrentHashMap<String, Boolean>())
    private val meshReadySentAt = ConcurrentHashMap<String, Long>()
    private val meshReconnectFailures = ConcurrentHashMap<String, Int>()
    private val lastRstEndpoints = ConcurrentHashMap<String, Pair<String, Int>>()
    private val inFlightSockets: MutableSet<Socket> =
        Collections.newSetFromMap(ConcurrentHashMap<Socket, Boolean>())
    private val endpointMappingSockets = ConcurrentHashMap<Pair<DirectFamily, Int>, Socket>()
    private val endpointMappingStreams = ConcurrentHashMap<Socket, Pair<java.io.InputStream, java.io.OutputStream>>()
    private val nextTppPingId = AtomicLong(System.nanoTime())
    private val coordClockSamples = ArrayDeque<Pair<Long, Long>>()
    @Volatile private var coordClockOffsetMs: Long? = null
    @Volatile private var ipv4ConnectMs: Long? = null
    private val activeDirectPorts = ConcurrentHashMap<DirectFamily, Int>()
    private val coordinatorDead = AtomicBoolean(false)
    private val coordinatorProbeServers = ConcurrentHashMap<String, java.net.ServerSocket>()
    private val preferredPortOffsets = ConcurrentHashMap<DirectFamily, Int>()
    @Volatile private var activePortPoolV4: List<Int> = emptyList()
    @Volatile private var activePortPoolV6: List<Int> = emptyList()
    private val ipv4PortPool = java.util.Collections.synchronizedList(mutableListOf<Pair<Int, Int>>())
    private val ipv6PortPool = java.util.Collections.synchronizedList(mutableListOf<Pair<Int, Int>>())
    private val connectionGeneration = AtomicLong(0)
    private val pendingTppPings = ConcurrentHashMap<Long, Pair<String, Long>>()
    private val directListeners = mutableMapOf<DirectFamily, ServerSocket>()
    private val directPunchMutex = Mutex()
    private var tunnel: ParcelFileDescriptor? = null
    private var tunnelInput: FileInputStream? = null
    private var tunnelOutput: FileOutputStream? = null
    private val disconnectRequested = AtomicBoolean(false)
    private val restartRequested = AtomicBoolean(false)
    private val stopRefreshStarted = AtomicBoolean(false)
    @Volatile private var pendingDisconnectJob: Job? = null
    @Volatile private var pendingRestartJob: Job? = null
    @Volatile private var latestStartId: Int = -1
    @Volatile private var destroyed: Boolean = false
    private var connectionWakeLock: PowerManager.WakeLock? = null
    private var connectionWifiLock: WifiManager.WifiLock? = null
    private lateinit var connectivityManager: ConnectivityManager
    @Volatile private var underlyingNetworkSignature: String? = null
    @Volatile private var underlyingNetwork: Network? = null
    @Volatile private var activeLocalIpv4: String? = null
    @Volatile private var activeLocalIpv6: String? = null
    @Volatile private var physicalLanAddresses: List<ByteArray> = emptyList()
    @Volatile private var physicalLanPrefixes: List<RoutePrefix> = emptyList()

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val linkProperties = connectivityManager.getLinkProperties(network) ?: return
            handleUnderlyingNetwork(network, linkProperties, "available")
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            handleUnderlyingNetwork(network, linkProperties, "addresses-changed")
        }

        override fun onLost(network: Network) {
            val lostActiveNetwork = synchronized(this@TcpPeerVpnService) {
                if (underlyingNetwork != network) {
                    false
                } else {
                    underlyingNetwork = null
                    underlyingNetworkSignature = null
                    activeLocalIpv4 = null
                    activeLocalIpv6 = null
                    physicalLanAddresses = emptyList()
                    physicalLanPrefixes = emptyList()
                    true
                }
            }
            if (lostActiveNetwork) {
                runCatching { setUnderlyingNetworks(null) }
            }
            if (lostActiveNetwork && connectionJob?.isActive == true && !disconnectRequested.get()) {
                Log.i(TAG, "Physical underlay lost network=$network; abandoning the old TCPeer session")
                restartForNetworkChange()
            }
        }
    }

    private fun readKernelIpv6Flags(): Map<String, Int> {
        val result = HashMap<String, Int>()
        runCatching {
            val file = java.io.File("/proc/net/if_inet6")
            if (!file.canRead()) return@runCatching
            file.forEachLine { line ->
                val parts = line.trim().split(Regex("\\s+"))
                if (parts.size != 6) return@forEachLine
                val rawHex = parts[0]
                val flags = parts[4].toIntOrNull(16) ?: return@forEachLine
                if (rawHex.length == 32) {
                    result[rawHex.lowercase()] = flags
                }
            }
        }
        return result
    }

    private fun ipv6HexKey(address: InetAddress): String? {
        val bytes = address.address
        if (bytes.size != 16) return null
        val sb = StringBuilder(32)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            sb.append("0123456789abcdef"[v ushr 4])
            sb.append("0123456789abcdef"[v and 0x0F])
        }
        return sb.toString()
    }

    private fun selectStableLinkAddresses(linkAddresses: List<android.net.LinkAddress>): List<android.net.LinkAddress> {
        val kernelFlags = readKernelIpv6Flags()
        fun effectiveFlags(link: android.net.LinkAddress): Int {
            val kFlags = ipv6HexKey(link.address)?.let { kernelFlags[it] }
            return kFlags ?: link.flags
        }
        // Keep stable-only filtering: exclude temporary (0x01), DAD-failed (0x08), tentative (0x40).
        val nonTemp = linkAddresses.filter { (effectiveFlags(it) and 0x49) == 0 }
        val nonIpv6 = nonTemp.filterNot { TransportPolicy.isUsableIpv6(it.address) }
        val usableIpv6 = nonTemp.filter { TransportPolicy.isUsableIpv6(it.address) }
        // Prefer non-deprecated (no 0x20) stable IPv6; keep deprecated stable IPv6 only as fallback (v1.0-beta.121).
        val preferredIpv6 = usableIpv6.filter { (effectiveFlags(it) and 0x20) == 0 }
        return nonIpv6 + preferredIpv6.ifEmpty { usableIpv6 }
    }

    private fun handleUnderlyingNetwork(network: Network, linkProperties: LinkProperties, reason: String) {
            val capabilities = connectivityManager.getNetworkCapabilities(network) ?: return
            if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
            if (!capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return
            val lanAddrs = mutableListOf<ByteArray>()
            val lanPrefixList = mutableListOf<RoutePrefix>()
            for (link in linkProperties.linkAddresses) {
                val addr = link.address
                if (addr.isAnyLocalAddress || addr.isLoopbackAddress) continue
                lanAddrs.add(addr.address)
                if (link.prefixLength > 0 && link.prefixLength < addr.address.size * 8) {
                    lanPrefixList.add(RoutePrefix(addr.address, link.prefixLength))
                }
            }
            physicalLanAddresses = lanAddrs
            physicalLanPrefixes = lanPrefixList
            val stableLinks = selectStableLinkAddresses(linkProperties.linkAddresses)
            val addresses = stableLinks.map { it.address }
            val (ipv4, ipv6) = TransportPolicy.localAddresses(addresses)
            // Track reachability changes without treating an IPv6 privacy-IID
            // rotation as a new underlay.  Using only the Network handle left
            // a session permanently IPv4-only when Android delivered the
            // handle before SLAAC had installed its GUA.  Include exact IPv4
            // addresses and IPv6 network prefixes: a family/prefix appearing,
            // disappearing, or changing now forces endpoint rediscovery, while
            // a temporary address rotating inside the same prefix does not.
            val ipv4Hosts = ipv4.map { it.hostAddress.orEmpty() }.filter { it.isNotEmpty() }
            val ipv6Hosts = ipv6.map { it.hostAddress?.substringBefore('%').orEmpty() }.filter { it.isNotEmpty() }
            val effectiveIpv4 = activeLocalIpv4?.takeIf { it in ipv4Hosts } ?: ipv4Hosts.firstOrNull().orEmpty()
            val effectiveIpv6 = activeLocalIpv6?.takeIf { it in ipv6Hosts } ?: ipv6Hosts.firstOrNull().orEmpty()
            val signature = "$network|v4=$effectiveIpv4|v6=$effectiveIpv6"
            val coordOnIpv4 = coordinatorSocket?.takeUnless { it.isClosed }?.inetAddress is Inet4Address
            val shouldUpgradeToIpv6 = coordOnIpv4 && ipv6Hosts.isNotEmpty() && coordinatorHasIpv6
            val changed = synchronized(this) {
                val previousNetwork = underlyingNetwork
                val previous = underlyingNetworkSignature
                underlyingNetwork = network
                underlyingNetworkSignature = signature
                if (previousNetwork == null) {
                    shouldUpgradeToIpv6
                } else if (previousNetwork != network) {
                    true
                } else {
                    (previous != null && previous != signature) || shouldUpgradeToIpv6
                }
            }
            if (tunnel != null) {
                runCatching { setUnderlyingNetworks(arrayOf(network)) }
            }
            if (changed && connectionJob?.isActive == true && !disconnectRequested.get()) {
                Log.i(
                    TAG,
                    "Physical underlay changed reason=$reason network=$network " +
                        "IPv4=${ipv4.joinToString { it.hostAddress.orEmpty() }} " +
                        "IPv6=${ipv6.joinToString { it.hostAddress?.substringBefore('%').orEmpty() }}; " +
                        "abandoning the old TCPeer session",
                )
                restartForNetworkChange()
            }
        }

    override fun onCreate() {
        super.onCreate()
        activeServiceInstance.set(this)
        TcpPeerRuntime.setServiceActive(true)
        createNotificationChannel()
        connectivityManager = getSystemService(ConnectivityManager::class.java)
        // Request a concrete non-VPN underlay instead of observing only the
        // current default network.  During a handover from another VPN, the
        // default is still that VPN and allNetworks can contain stale physical
        // handles which netd no longer permits this UID to select.
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        connectivityManager.requestNetwork(request, networkCallback)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        latestStartId = startId
        // Android 12+ throws ForegroundServiceDidNotStartInTimeException if a
        // service launched via startForegroundService() does not call
        // startForeground() within 5 seconds on every branch (including DISCONNECT).
        runCatching { showForeground(TcpPeerRuntime.state.value.status) }
        Log.i(TAG, "onStartCommand action=${intent?.action ?: "null"} startId=$startId desired=${isConnectionDesired()}")
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                setConnectionDesired(false)
                disconnect()
                return Service.START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                setConnectionDesired(true)
                TcpPeerRuntime.setServiceActive(true)
                if (
                    connectionJob?.isActive != true ||
                    disconnectRequested.get() ||
                    TcpPeerRuntime.state.value.status == ConnectionStatus.DISCONNECTED
                ) {
                    connect()
                }
            }
            ACTION_RENAME_DEVICE -> {
                renameDevice(intent.getStringExtra(EXTRA_DEVICE_NAME).orEmpty())
                if (!isConnectionDesired()) {
                    stopSelf(startId)
                    return Service.START_NOT_STICKY
                }
            }
            else -> {
                // START_STICKY restarts arrive with a null Intent. Reconnect
                // only when the user explicitly left TCPeer enabled.
                if (!isConnectionDesired()) {
                    TcpPeerRuntime.setServiceActive(false)
                    stopSelf(startId)
                    return Service.START_NOT_STICKY
                }
                TcpPeerRuntime.setServiceActive(true)
                if (connectionJob?.isActive != true) connect()
            }
        }
        return Service.START_STICKY
    }

    private fun setConnectionDesired(desired: Boolean) {
        val saved = getSharedPreferences(SERVICE_STATE_PREFERENCES, MODE_PRIVATE)
            .edit()
            .putBoolean(CONNECTION_DESIRED_KEY, desired)
            .commit()
        if (!saved) Log.w(TAG, "Could not persist requested VPN state=$desired")
    }

    private fun isConnectionDesired(): Boolean =
        getSharedPreferences(SERVICE_STATE_PREFERENCES, MODE_PRIVATE)
            .getBoolean(CONNECTION_DESIRED_KEY, false)

    private fun renameDevice(displayName: String) {
        if (displayName.length !in 1..64 || displayName.any { it.code !in 32..126 }) return
        serviceScope.launch {
            runCatching {
                activeCoordinatorOutput?.takeIf { coordinatorSocket?.takeUnless { s -> s.isClosed } != null }?.let { output ->
                    writeCoordinatorControl(output, ControlMessage("RENAME-DEVICE", linkedMapOf(
                        "Device-Name" to displayName,
                    )))
                }
            }.onFailure { Log.w(TAG, "Could not rename this device while connected", it) }
        }
    }

    override fun onRevoke() {
        disconnect()
        super.onRevoke()
    }

    override fun onDestroy() {
        destroyed = true
        runCatching { connectivityManager.unregisterNetworkCallback(networkCallback) }
        connectionGeneration.incrementAndGet()
        closeResources()
        releaseConnectionWakeLock()
        if (activeServiceInstance.compareAndSet(this, null)) {
            TcpPeerRuntime.setServiceActive(false)
        }
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun connect() {
        acquireConnectionWakeLock()
        pendingDisconnectJob?.cancel()
        pendingDisconnectJob = null
        pendingRestartJob?.cancel()
        pendingRestartJob = null
        connectionJob?.cancel()
        val generation = connectionGeneration.incrementAndGet()
        disconnectRequested.set(false)
        restartRequested.set(false)
        stopRefreshStarted.set(false)
        meshPunchActive.clear()
        meshConnecting.clear()
        meshReadySentAt.clear()
        TcpPeerRuntime.setServiceActive(true)
        showForeground(ConnectionStatus.CONNECTING)
        TcpPeerRuntime.replace(VpnRuntimeState(
            status = ConnectionStatus.CONNECTING,
            detail = "Authenticating with coordinator and discovering endpoints.",
        ))
        connectionJob = serviceScope.launch {
            try {
                val config = ConfigurationStore(this@TcpPeerVpnService).load().also { it.validate() }
                runConnection(config, generation)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                if (!disconnectRequested.get() && !destroyed && activeServiceInstance.get() === this@TcpPeerVpnService && connectionGeneration.get() == generation) {
                    Log.e(TAG, "Connection failed", error)
                    reportClientError(error)
                    TcpPeerRuntime.update {
                        it.copy(
                            status = ConnectionStatus.NO_DIRECT_CONNECTION,
                            endpoint = "-",
                            overlayIpv4 = "-",
                            overlayIpv6 = "-",
                            detail = error.message ?: "The direct connection failed.",
                            connectedAtMillis = null,
                            devices = it.devices.map { device ->
                                device.copy(connectedUsing = "-", transport = "-")
                            },
                        )
                    }
                    updateNotification(ConnectionStatus.NO_DIRECT_CONNECTION)
                }
            } finally {
                // A cancelled API 28 service session may finish after a new
                // ACTION_CONNECT has already started. Its cleanup must never
                // close sockets or overwrite UI state owned by that new run.
                if (connectionGeneration.get() != generation) {
                    // A user-requested disconnect also changes the generation.
                    // If no newer connect reset this flag, the old worker has
                    // only now actually left its blocking I/O. Repeat the
                    // service/foreground teardown at this point;
                    // otherwise its system VPN notification remains until
                    // unrelated traffic wakes the process again.
                    if (disconnectRequested.get() && !destroyed && activeServiceInstance.get() === this@TcpPeerVpnService) {
                        Log.i(TAG, "Completing deferred disconnect for generation=$generation")
                        closeResources()
                        TcpPeerRuntime.replace(VpnRuntimeState())
                        TcpPeerRuntime.setServiceActive(false)
                        removeForegroundNotification()
                        stopAfterConnectivityRefresh()
                    } else if (disconnectRequested.get()) {
                        Log.i(TAG, "Skipping deferred disconnect for destroyed/superseded service instance generation=$generation")
                        closeResources()
                    } else {
                        Log.i(TAG, "Superseded connection generation=$generation stopped")
                    }
                    return@launch
                }
                closeResources()

                val networkRestart = restartRequested.getAndSet(false)

                if (disconnectRequested.get()) {
                    if (destroyed || activeServiceInstance.get() !== this@TcpPeerVpnService) {
                        Log.i(TAG, "Skipping post-run cleanup for destroyed/superseded service instance generation=$generation")
                        return@launch
                    }
                    connectionJob = null
                    TcpPeerRuntime.replace(VpnRuntimeState())
                    removeForegroundNotification()
                    stopAfterConnectivityRefresh()
                } else {
                    if (destroyed || activeServiceInstance.get() !== this@TcpPeerVpnService) {
                        Log.i(TAG, "Skipping reconnect for destroyed/superseded service instance generation=$generation")
                        return@launch
                    }
                    connectionJob = null

                    TcpPeerRuntime.replace(
                        VpnRuntimeState(
                            status = ConnectionStatus.CONNECTING,
                            detail = if (networkRestart) {
                                "Underlying network changed. Reconnecting."
                            } else {
                                "Connection lost. Reconnecting."
                            },
                        ),
                    )
                    updateNotification(ConnectionStatus.CONNECTING)

                    pendingRestartJob = serviceScope.launch {
                        delay(750)
                        if (!disconnectRequested.get() &&
                            connectionGeneration.get() == generation &&
                            connectionJob?.isActive != true
                        ) {
                            connect()
                        }
                    }
                }
            }
        }
    }

    private fun restartForNetworkChange() {
        if (disconnectRequested.get()) return
        restartRequested.set(true)
        pendingRestartJob?.cancel()
        val newGeneration = connectionGeneration.incrementAndGet()
        TcpPeerRuntime.replace(
            VpnRuntimeState(
                status = ConnectionStatus.CONNECTING,
                detail = "Underlying network changed. Rediscovering public endpoints.",
            ),
        )
        updateNotification(ConnectionStatus.CONNECTING)
        connectionJob?.cancel()
        closeResources()
        pendingRestartJob = serviceScope.launch {
            delay(500)
            if (
                !disconnectRequested.get() &&
                connectionGeneration.get() == newGeneration &&
                connectionJob?.isActive != true
            ) {
                restartRequested.set(false)
                connect()
            }
        }
    }

    private fun reportClientError(error: Exception) {
        val detail = (error.message ?: error.javaClass.simpleName)
            .replace('\r', ' ')
            .replace('\n', ' ')
            .take(300)
        runCatching {
            activeCoordinatorOutput?.takeIf { coordinatorSocket?.takeUnless { s -> s.isClosed } != null }?.let { output ->
                writeCoordinatorControl(output, ControlMessage("CLIENT-ERROR", linkedMapOf(
                    "Detail" to detail,
                )))
            }
        }
    }

    private suspend fun runConnection(
        config: VpnConfiguration,
        generation: Long,
    ) = withContext(Dispatchers.IO) {
        updateConnecting("Resolving the coordinator DNS name.")
        val physicalNetwork = withTimeout(10_000) {
            var selected: Network? = null
            while (selected == null) {
                selected = synchronized(this@TcpPeerVpnService) { underlyingNetwork }
                    ?.takeIf { network ->
                        connectivityManager.getNetworkCapabilities(network)?.let { capabilities ->
                            !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                        } == true
                    }
                if (selected == null) delay(50)
            }
            selected
        }
        val activeLinkProperties = physicalNetwork?.let(connectivityManager::getLinkProperties)
        val allLinkAddresses = activeLinkProperties?.linkAddresses.orEmpty()
        val kernelAddresses = activeLinkProperties?.interfaceName?.let { name ->
            runCatching { NetworkInterface.getByName(name)?.inetAddresses?.toList() }
                .onFailure { Log.w(TAG, "Cannot read current addresses on interface $name", it) }
                .getOrNull()
        }
        val currentLinks = if (kernelAddresses == null) allLinkAddresses else allLinkAddresses.filter { link ->
            !TransportPolicy.isUsableIpv6(link.address) ||
                kernelAddresses.any { it.address.contentEquals(link.address.address) }
        }
        val stableLinks = selectStableLinkAddresses(currentLinks)
        // Some Android versions retain the TENTATIVE flag in LinkProperties
        // after the kernel has finished DAD. Test the exact source address
        // on the selected interface before using it to choose the coordinator family.
        val recoveredLinks = if (kernelAddresses != null &&
            stableLinks.none { TransportPolicy.isUsableIpv6(it.address) }
        ) {
            currentLinks.filter { link ->
                TransportPolicy.isUsableIpv6(link.address) &&
                    (link.flags and 0x40) != 0 && (link.flags and 0x09) == 0 &&
                    runCatching {
                        OsTcpSocket(OsConstants.AF_INET6).use { probe ->
                            probe.bindNetwork(physicalNetwork)
                            probe.bind(InetSocketAddress(link.address, 0))
                        }
                    }.onSuccess {
                        Log.i(TAG, "Kernel confirmed IPv6 source ${link.address.hostAddress} on network=$physicalNetwork")
                    }.isSuccess
            }
        } else {
            emptyList()
        }
        val stableLinkAddresses = stableLinks + recoveredLinks
        val activeAddresses = stableLinkAddresses.map { it.address } +
            TransportPolicy.clatIpv4Addresses()
        var (localIpv4, localIpv6) = TransportPolicy.localAddresses(activeAddresses)
        if (localIpv6.isEmpty() && kernelAddresses != null) {
            val kernelFlags = readKernelIpv6Flags()
            val stableKernelIpv6 = kernelAddresses.filterIsInstance<Inet6Address>().filter { addr ->
                val flags = ipv6HexKey(addr)?.let { kernelFlags[it] } ?: 0
                // Stable-only: exclude temporary (0x01), DAD-failed (0x08), tentative (0x40).
                (flags and 0x49) == 0 && TransportPolicy.isUsableIpv6(addr)
            }
            val preferredKernelIpv6 = stableKernelIpv6.filter { addr ->
                val flags = ipv6HexKey(addr)?.let { kernelFlags[it] } ?: 0
                (flags and 0x20) == 0
            }
            val candidates = preferredKernelIpv6.ifEmpty { stableKernelIpv6 }
            val kernelIpv6 = candidates.filter { addr ->
                runCatching {
                    OsTcpSocket(OsConstants.AF_INET6).use { probe ->
                        probe.bindNetwork(physicalNetwork)
                        probe.bind(InetSocketAddress(addr, 0))
                    }
                }.onSuccess {
                    Log.i(TAG, "Kernel-confirmed global IPv6 ${addr.hostAddress?.substringBefore('%')} on network=$physicalNetwork (LinkProperties lagged)")
                }.isSuccess
            }
            if (kernelIpv6.isNotEmpty()) {
                localIpv6 = kernelIpv6
            }
        }
        val rawLinkFlags = if (localIpv6.isEmpty()) {
            " rawLinks=[${allLinkAddresses.joinToString { "${it.address.hostAddress}(flags=0x${it.flags.toString(16)})" }}]"
        } else {
            ""
        }
        Log.i(
            TAG,
            "Endpoint discovery network=$physicalNetwork IPv4=${localIpv4.joinToString { it.hostAddress.orEmpty() }} " +
                "IPv6=${localIpv6.joinToString { it.hostAddress?.substringBefore('%').orEmpty() }}$rawLinkFlags",
        )
        activeLocalIpv6 = localIpv6.firstOrNull()?.hostAddress?.substringBefore('%')
        fun performCoordinatorHandshake(
            bindPort: Int,
            claimedControlPort: Int? = null,
        ): Triple<Socket, Pair<java.io.InputStream, java.io.OutputStream>, ControlMessage> {
            val sock = publishCoordinatorSocket(
                generation,
                openCoordinator(config, localIpv6.isNotEmpty(), physicalNetwork, localIpv6.firstOrNull(), bindPort),
            )
            val (inp, out) = negotiatePqStreams(sock, config)
            activeCoordinatorOutput = out
            val authFields = linkedMapOf(
                "Network" to config.network,
                "Peer-ID" to config.peerId,
                "Password" to config.secret,
            )
            writeCoordinatorControl(out, ControlMessage("AUTH", authFields))
            val authentication = TcpPeerProtocol.readControl(inp)
            if (authentication.command != "AUTH-OK") {
                closeQuietly(sock)
                throw ProtocolException(authentication.field("Reason") ?: "Coordinator authentication failed")
            }
            val reqCmd = if (claimedControlPort == null) "GET-NEW-CONTROL-PORT" else "GET-PORT-POOL-INFO"
            val expectedCmd = if (claimedControlPort == null) "NEW-CONTROL-PORT" else "PORT-POOL-INFO"
            writeCoordinatorControl(out, ControlMessage(reqCmd))
            val info = TcpPeerProtocol.readControl(inp)
            if (info.command != expectedCmd) {
                closeQuietly(sock)
                throw ProtocolException("Coordinator did not send $expectedCmd (got ${info.command})")
            }
            return Triple(sock, inp to out, info)
        }

        updateConnecting("Authenticating with coordinator (X25519MLKEM768 + AES-256-GCM).")
        var (coordinator, controlPair, observed) = performCoordinatorHandshake(config.directPort, null)
        val assignedControlPort = observed.field("Control-Port")?.toIntOrNull()
            ?.takeIf { it in 10000..65535 && it != config.directPort }
        if (assignedControlPort != null) {
            Log.i(TAG, "Sending BYE! on bootstrap coordinator socket :${config.directPort} and migrating control to :$assignedControlPort")
            runCatching {
                coordinator.soTimeout = 15_000
                writeCoordinatorControl(controlPair.second, ControlMessage("BYE!"))
                val ack = TcpPeerProtocol.readControl(controlPair.first)
                if (ack.command == "BYE-ACK") {
                    Log.d(TAG, "Received BYE-ACK on bootstrap socket :${config.directPort}")
                }
            }
            closeQuietly(coordinator)
            val migrated = performCoordinatorHandshake(assignedControlPort, assignedControlPort)
            coordinator = migrated.first
            controlPair = migrated.second
            observed = migrated.third
        }
        var controlInput: java.io.InputStream = controlPair.first
        var controlOutput: java.io.OutputStream = controlPair.second
        activeCoordinatorOutput = controlOutput
        Log.i(TAG, "Authenticated to coordinator using ${PqCrypto.KEM_ALG} + ${PqCrypto.CIPHER_ALG} (control=:${assignedControlPort ?: config.directPort})")
        writeCoordinatorControl(controlOutput, ControlMessage("WHERE-ARE-THE-PROBE-PORTS?"))
        val probeReply = TcpPeerProtocol.readControl(controlInput)
        if (probeReply.command != "HERE-ARE-THE-PROBE-PORTS!") {
            throw ProtocolException("Coordinator did not send HERE-ARE-THE-PROBE-PORTS! (got ${probeReply.command})")
        }
        val coordProbePortV4 = probeReply.field("Probe-Port-IPv4")?.toIntOrNull()?.takeIf { it in 1..65535 } ?: 0
        val coordProbePortV6 = probeReply.field("Probe-Port-IPv6")?.toIntOrNull()?.takeIf { it in 1..65535 } ?: 0
        updateConnecting("Discovering mapped TCP ports.")
        preferredPortOffsets.clear()
        activeDirectPorts[DirectFamily.IPV4] = config.directPort
        activeDirectPorts[DirectFamily.IPV6] = config.directPort
        fun parsePool(header: String): List<Int> = observed.field(header)
            ?.split(",")
            ?.mapNotNull { it.trim().toIntOrNull()?.takeIf { p -> p in 1..65535 } }
            ?.distinct()
            .orEmpty()
        val fallbackPool = parsePool("Port-Pool").ifEmpty { (0 until 8).map { config.directPort + it } }
        val portPoolV4 = parsePool("Port-Pool-IPv4").ifEmpty { fallbackPool }
        val portPoolV6 = parsePool("Port-Pool-IPv6").ifEmpty { fallbackPool }
        activePortPoolV4 = portPoolV4
        activePortPoolV6 = portPoolV6
        activeDirectPorts[DirectFamily.IPV4] = portPoolV4.first()
        activeDirectPorts[DirectFamily.IPV6] = portPoolV6.first()
        Log.i(TAG, "Using Port-Pool: IPv4=${portPoolV4.joinToString(",")} IPv6=${portPoolV6.joinToString(",")} (control=:${config.directPort})")
        ipv4PortPool.clear()
        ipv6PortPool.clear()
        var endpointIpv4: PublicEndpoint? = null
        var endpointIpv6: PublicEndpoint? = null
        suspend fun queryPoolPortIndefinitely(family: DirectFamily, port: Int): PublicEndpoint? {
            while (
                !disconnectRequested.get() &&
                !destroyed &&
                connectionGeneration.get() == generation &&
                coordinatorSocket?.takeUnless { it.isClosed } != null
            ) {
                val result = queryPublicEndpoint(
                    config,
                    family,
                    physicalNetwork,
                    bindPort = port,
                    maxAttempts = 3,
                )
                if (result != null) return result
                runCatching {
                    writeCoordinatorControl(controlOutput, ControlMessage("PONG"))
                }
                Log.w(TAG, "Retrying endpoint pool query for ${familyLabel(family)} port=$port")
                delay(250)
            }
            return null
        }
        if (localIpv6.isNotEmpty()) {
            portPoolV6.forEach { port ->
                updateConnecting("Discovering mapped IPv6 port ($port).")
                queryPoolPortIndefinitely(DirectFamily.IPV6, port)?.let {
                    if (endpointIpv6 == null) endpointIpv6 = it
                    ipv6PortPool.add(port to it.port)
                }
            }
        }
        if (localIpv4.isNotEmpty()) {
            portPoolV4.forEach { port ->
                updateConnecting("Discovering mapped IPv4 port ($port).")
                queryPoolPortIndefinitely(DirectFamily.IPV4, port)?.let {
                    if (endpointIpv4 == null) endpointIpv4 = it
                    ipv4PortPool.add(port to it.port)
                }
            }
        }
        var advertisedIpv4 = ""
        var advertisedIpv6 = ""

        fun upsertPortPool(
            pool: MutableList<Pair<Int, Int>>,
            localPort: Int,
            publicPort: Int,
        ) {
            synchronized(pool) {
                val idx = pool.indexOfFirst { it.first == localPort }
                if (idx >= 0) {
                    pool[idx] = localPort to publicPort
                } else {
                    pool.add(localPort to publicPort)
                }
            }
        }

        fun formatPortPool(pool: List<Pair<Int, Int>>): String =
            synchronized(pool) { pool.joinToString(",") { "${it.first}:${it.second}" } }

        fun unstableIpv6Addresses(): Set<ByteArray> {
            val unstable = mutableListOf<ByteArray>()
            runCatching {
                val file = java.io.File("/proc/net/if_inet6")
                if (!file.canRead()) return@runCatching
                file.forEachLine { line ->
                    val parts = line.trim().split(Regex("\\s+"))
                    if (parts.size != 6) return@forEachLine
                    val rawHex = parts[0]
                    val flags = parts[4].toIntOrNull(16) ?: return@forEachLine
                    // Exclude temporary (0x01), DAD-failed (0x08), deprecated (0x20), tentative (0x40)
                    if ((flags and 0x69) != 0 && rawHex.length == 32) {
                        val bytes = ByteArray(16) { i ->
                            rawHex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
                        }
                        unstable.add(bytes)
                    }
                }
            }
            return unstable.toSet()
        }

        fun isClatIpv4(address: Inet4Address): Boolean {
            val bytes = address.address
            // RFC 7335: 192.0.0.0/29 is reserved for IPv4 Service Continuity (464XLAT/CLAT).
            return (bytes[0].toInt() and 0xFF) == 192 &&
                (bytes[1].toInt() and 0xFF) == 0 &&
                (bytes[2].toInt() and 0xFF) == 0 &&
                (bytes[3].toInt() and 0xF8) == 0
        }

        fun discoverSecondarySystemAddresses(
            primaryIpv4: String,
            primaryIpv6: String,
        ): Pair<List<String>, List<String>> {
            val secIpv4 = linkedSetOf<String>()
            val secIpv6 = linkedSetOf<String>()
            val unstableV6 = unstableIpv6Addresses()
            runCatching {
                val interfaces = java.net.NetworkInterface.getNetworkInterfaces()?.toList()
                    ?: return emptyList<String>() to emptyList()
                val primaryV4Ifaces = interfaces.filter { iface ->
                    primaryIpv4.isNotBlank() && iface.inetAddresses.toList().any {
                        it is Inet4Address && it.hostAddress == primaryIpv4
                    }
                }.map { it.name }.toSet()
                val primaryV6Ifaces = interfaces.filter { iface ->
                    primaryIpv6.isNotBlank() && iface.inetAddresses.toList().any {
                        it is Inet6Address && it.hostAddress?.substringBefore('%') == primaryIpv6
                    }
                }.map { it.name }.toSet()
                for (iface in interfaces) {
                    if (!iface.isUp || iface.isLoopback) continue
                    val name = iface.name?.lowercase().orEmpty()
                    if (name == "lo" || name.startsWith("tun") || name.startsWith("dummy") ||
                        name.startsWith("v4-") || name.startsWith("clat") ||
                        name.startsWith("tailscale") || name.startsWith("wg") ||
                        name.startsWith("docker") || name.startsWith("veth") ||
                        name.startsWith("virbr") || name.startsWith("br-")
                    ) continue
                    val addrs = iface.inetAddresses ?: continue
                    for (addr in addrs) {
                        if (addr.isLinkLocalAddress || addr.isLoopbackAddress || addr.isMulticastAddress || addr.isAnyLocalAddress) {
                            continue
                        }
                        val host = addr.hostAddress?.substringBefore('%') ?: continue
                        if (host.isBlank()) continue
                        if (addr is Inet6Address) {
                            if (unstableV6.any { it.contentEquals(addr.address) }) continue
                            if (iface.name !in primaryV6Ifaces && host != primaryIpv6) secIpv6.add(host)
                        } else if (addr is Inet4Address) {
                            if (isClatIpv4(addr)) continue
                            if (iface.name !in primaryV4Ifaces && host != primaryIpv4) secIpv4.add(host)
                        }
                    }
                }
            }
            return secIpv4.toList() to secIpv6.toList()
        }

        var advertisedSecondaryIpv4: Set<String> = emptySet()
        var advertisedSecondaryIpv6: Set<String> = emptySet()
        var advertisedLocalIpv4: String = ""
        var advertisedLocalIpv6: String = ""
        var advertisedLocalIpv4Prefix: String = ""

        fun buildRegisterMessage(): ControlMessage {
            advertisedIpv4 = endpointIpv4?.address.orEmpty()
            advertisedIpv6 = endpointIpv6?.address.orEmpty()
            val mappedIpv4Port = endpointIpv4?.port
            val mappedIpv6Port = endpointIpv6?.port
            val localIpv4Address = localIpv4.firstOrNull { it.hostAddress == advertisedIpv4 }
                ?: localIpv4.firstOrNull()
            val localIpv6Address = if (advertisedIpv6.isNotEmpty()) {
                localIpv6.firstOrNull { it.hostAddress?.substringBefore('%') == advertisedIpv6 }
                    ?: localIpv6.firstOrNull()
            } else null
            val localIpv4Primary = localIpv4Address?.hostAddress.orEmpty()
            val localIpv6Primary = localIpv6Address?.hostAddress?.substringBefore('%').orEmpty()
            val (secIpv4, secIpv6) = discoverSecondarySystemAddresses(
                primaryIpv4 = advertisedIpv4.ifBlank { localIpv4Primary },
                primaryIpv6 = advertisedIpv6.ifBlank { localIpv6Primary },
            )
            val filteredSecIpv4 = secIpv4.filter { it != localIpv4Primary && it != advertisedIpv4 }
            val filteredSecIpv6 = secIpv6.filter { it != localIpv6Primary && it != advertisedIpv6 }
            advertisedSecondaryIpv4 = filteredSecIpv4.toSet()
            advertisedSecondaryIpv6 = filteredSecIpv6.toSet()
            val ipv4List = buildList {
                if (advertisedIpv4.isNotBlank() && !advertisedIpv4.startsWith("192.0.0.")) add(advertisedIpv4)
                filteredSecIpv4.filterNot { it.startsWith("192.0.0.") }.forEach(::add)
            }
            val ipv6List = buildList {
                if (advertisedIpv6.isNotBlank()) add(advertisedIpv6)
                filteredSecIpv6.forEach(::add)
            }
            activeLocalIpv4 = localIpv4Address?.hostAddress
            activeLocalIpv6 = localIpv6Address?.hostAddress?.substringBefore('%')
            advertisedLocalIpv4 = localIpv4Primary
            advertisedLocalIpv6 = localIpv6Primary
            advertisedLocalIpv4Prefix = TransportPolicy.prefixLength(localIpv4Address)?.toString() ?: ""
            val ipv4PoolSnapshot = synchronized(ipv4PortPool) { ipv4PortPool.toList() }
            val ipv6PoolSnapshot = synchronized(ipv6PortPool) { ipv6PortPool.toList() }
            val ipv4Mapping = probeMappingBehavior(
                config, DirectFamily.IPV4, physicalNetwork, ipv4PoolSnapshot, coordProbePortV4,
            )
            val ipv6Mapping = probeMappingBehavior(
                config, DirectFamily.IPV6, physicalNetwork, ipv6PoolSnapshot, coordProbePortV6,
            )
            val ipv4Guesses = if (ipv4Mapping != "EIM") {
                EdmPredictor.predictPorts(ipv4PoolSnapshot.map { it.second }.sorted())
            } else {
                null
            }
            val ipv6Guesses = if (ipv6Mapping != "EIM") {
                EdmPredictor.predictPorts(ipv6PoolSnapshot.map { it.second }.sorted())
            } else {
                null
            }
            val registerFields = linkedMapOf(
                "Peer-ID" to config.peerId,
                "Device-Name" to config.deviceName,
                "IPv4" to ipv4List.joinToString(","),
                "IPv6" to ipv6List.joinToString(","),
                "Mapped-IPv4-Port" to (mappedIpv4Port?.toString() ?: ""),
                "Mapped-IPv6-Port" to (mappedIpv6Port?.toString() ?: ""),
                "Local-IPv4" to localIpv4Primary,
                "Local-IPv4-Prefix" to (TransportPolicy.prefixLength(localIpv4Address)?.toString() ?: ""),
                "Local-IPv6" to localIpv6Primary,
                "Port" to config.directPort.toString(),
                "Role" to "Client",
                "Platform" to "Android",
                "IPv4-Connect-Ms" to (ipv4ConnectMs?.toString() ?: ""),
                "IPv4-Port-Pool" to formatPortPool(ipv4PortPool),
                "IPv6-Port-Pool" to formatPortPool(ipv6PortPool),
                "IPv4-Mapping" to ipv4Mapping,
                "IPv6-Mapping" to ipv6Mapping,
            )
            if (ipv4Guesses != null) {
                registerFields["IPv4-Port-Guesses"] = EdmPredictor.formatPortGuesses(ipv4Guesses.guesses)
                Log.i(TAG, "EDM detected on IPv4: samples=${ipv4Guesses.samples} predicted=${ipv4Guesses.predictedPort}")
            }
            if (ipv6Guesses != null) {
                registerFields["IPv6-Port-Guesses"] = EdmPredictor.formatPortGuesses(ipv6Guesses.guesses)
                Log.i(TAG, "EDM detected on IPv6: samples=${ipv6Guesses.samples} predicted=${ipv6Guesses.predictedPort}")
            }
            return ControlMessage("REGISTER", registerFields)
        }

        fun sendUnderlayIpDeltaIfChanged() {
            val primaryV4 = advertisedIpv4.ifBlank { activeLocalIpv4.orEmpty() }
            val primaryV6 = advertisedIpv6.ifBlank { activeLocalIpv6.orEmpty() }
            val (curSecV4Raw, curSecV6Raw) = discoverSecondarySystemAddresses(
                primaryIpv4 = primaryV4,
                primaryIpv6 = primaryV6,
            )
            val currentSecV4 = curSecV4Raw.filter { it != activeLocalIpv4 && it != advertisedIpv4 }.toSet()
            val currentSecV6 = curSecV6Raw.filter { it != activeLocalIpv6 && it != advertisedIpv6 }.toSet()
            val addV4 = currentSecV4 - advertisedSecondaryIpv4
            val removeV4 = advertisedSecondaryIpv4 - currentSecV4
            val addV6 = currentSecV6 - advertisedSecondaryIpv6
            val removeV6 = advertisedSecondaryIpv6 - currentSecV6
            val curLocalV4 = activeLocalIpv4.orEmpty()
            val curLocalV6 = activeLocalIpv6.orEmpty()
            val localV4Changed = curLocalV4 != advertisedLocalIpv4
            val localV6Changed = curLocalV6 != advertisedLocalIpv6
            if (addV4.isEmpty() && removeV4.isEmpty() && addV6.isEmpty() && removeV6.isEmpty() &&
                !localV4Changed && !localV6Changed
            ) {
                return
            }
            val fields = linkedMapOf<String, String>()
            if (addV4.isNotEmpty()) fields["Add-IPv4"] = addV4.joinToString(",")
            if (removeV4.isNotEmpty()) fields["Remove-IPv4"] = removeV4.joinToString(",")
            if (addV6.isNotEmpty()) fields["Add-IPv6"] = addV6.joinToString(",")
            if (removeV6.isNotEmpty()) fields["Remove-IPv6"] = removeV6.joinToString(",")
            val prevLocalV4 = advertisedLocalIpv4
            val prevLocalV6 = advertisedLocalIpv6
            if (localV4Changed) {
                if (prevLocalV4.isNotBlank()) fields["Remove-Local-IPv4"] = prevLocalV4
                if (curLocalV4.isNotBlank()) {
                    fields["Add-Local-IPv4"] = curLocalV4
                    val curPrefix = localIpv4.firstOrNull { it.hostAddress == curLocalV4 }
                        ?.let { TransportPolicy.prefixLength(it)?.toString() }
                        .orEmpty()
                    if (curPrefix.isNotBlank()) fields["Local-IPv4-Prefix"] = curPrefix
                }
            }
            if (localV6Changed) {
                if (prevLocalV6.isNotBlank()) fields["Remove-Local-IPv6"] = prevLocalV6
                if (curLocalV6.isNotBlank()) fields["Add-Local-IPv6"] = curLocalV6
            }
            writeCoordinatorControl(controlOutput, ControlMessage("UPDATE-UNDERLAY-IPs", fields))
            advertisedSecondaryIpv4 = currentSecV4
            advertisedSecondaryIpv6 = currentSecV6
            advertisedLocalIpv4 = curLocalV4
            advertisedLocalIpv6 = curLocalV6
            Log.i(
                TAG,
                "Sent UPDATE-UNDERLAY-IPs +v4=${addV4.joinToString(",").ifEmpty { "-" }} " +
                    "-v4=${removeV4.joinToString(",").ifEmpty { "-" }} " +
                    "+v6=${addV6.joinToString(",").ifEmpty { "-" }} " +
                    "-v6=${removeV6.joinToString(",").ifEmpty { "-" }} " +
                    "+lv4=${if (localV4Changed) curLocalV4.ifEmpty { "-" } else "-"} " +
                    "-lv4=${if (localV4Changed) prevLocalV4.ifEmpty { "-" } else "-"} " +
                    "+lv6=${if (localV6Changed) curLocalV6.ifEmpty { "-" } else "-"} " +
                    "-lv6=${if (localV6Changed) prevLocalV6.ifEmpty { "-" } else "-"}"
            )
        }

        fun registerCurrentEndpoints() {
            writeCoordinatorControl(controlOutput, buildRegisterMessage())
            readExpectedControl(controlInput, controlOutput, "REGISTER-OK", "registration")
        }

        registerCurrentEndpoints()
        writeCoordinatorControl(controlOutput, ControlMessage("PEER-INFO", mapOf("Action" to "List-Request")))
        readDeviceList(controlInput)
        val targetPeerId = config.targetPeerId
        var family: DirectFamily
        var address: InetAddress
        var peerPort: Int
        var direct: Socket

        // Direct connect and endpoint discovery are blocking operations on
        // older Android releases. Keep the already authenticated control
        // session active while no coroutine is reading it, otherwise the
        // coordinator expires the peer in the middle of simultaneous-open.
        val preDirectControlLiveness = serviceScope.launch(Dispatchers.IO) {
            repeat(3) { idx ->
                if (idx > 0) delay(150)
                try {
                    writeCoordinatorControl(
                        controlOutput,
                        ControlMessage("PING", mapOf("T1" to System.currentTimeMillis().toString())),
                    )
                } catch (_: Throwable) {
                }
            }
            while (true) {
                delay(5_000)
                try {
                    writeCoordinatorControl(
                        controlOutput,
                        ControlMessage("PING", mapOf("T1" to System.currentTimeMillis().toString())),
                    )
                } catch (_: Throwable) {
                    break
                }
                endpointMappingSockets.entries.forEach { (key, socket) ->
                    try {
                        val (mIn, mOut) = endpointMappingStreams[socket] ?: return@forEach
                        synchronized(socket) {
                            TcpPeerProtocol.writeControl(mOut, ControlMessage("PING"))
                        }
                        socket.soTimeout = 15_000
                        val reply = TcpPeerProtocol.readControl(mIn)
                        if (reply.command == "PING") {
                            synchronized(socket) {
                                TcpPeerProtocol.writeControl(mOut, ControlMessage("PONG", reply.fields))
                            }
                            TcpPeerProtocol.readControl(mIn)
                        }
                    } catch (e: Throwable) {
                        closeQuietly(socket)
                        endpointMappingSockets.remove(key, socket)
                    }
                }
            }
        }
        try {
            if (coordClockOffsetMs == null) {
                writeCoordinatorControl(
                    controlOutput,
                    ControlMessage("PING", mapOf("T1" to System.currentTimeMillis().toString())),
                )
            }
            var directOpenFailures = 0
            while (true) {
                if (directOpenFailures == 0) {
                    updateConnecting("Waiting for $targetPeerId to become ready.")
                }
                writeCoordinatorControl(controlOutput, ControlMessage("PUNCH-READY", mapOf(
                    "Peer-ID" to targetPeerId,
                )))

                val punch = awaitPunchGo(controlInput, controlOutput, targetPeerId)

                family = when (punch.field("Family")) {
                    "IPv6" -> DirectFamily.IPV6
                    "IPv4" -> DirectFamily.IPV4
                    else -> throw ProtocolException("Coordinator returned an invalid direct family")
                }

                address = InetAddress.getByName(
                    punch.field("Address")
                        ?: throw ProtocolException("PUNCH-GO has no address")
                )

                if (family == DirectFamily.IPV6 && address !is Inet6Address)
                    throw ProtocolException("TCP6 requires an IPv6 endpoint")

                if (family == DirectFamily.IPV4 && address !is Inet4Address)
                    throw ProtocolException("TCP4 requires an IPv4 endpoint")

                if (
                    family == DirectFamily.IPV4 &&
                    localIpv6.isNotEmpty() &&
                    TransportPolicy.isUsableIpv6(address)
                ) {
                    throw ProtocolException("TCP4 is forbidden when both peers have usable IPv6")
                }

                val punchDelayMillis = computePunchDelayMs(punch)
                if (punchDelayMillis > 0)
                    kotlinx.coroutines.delay(punchDelayMillis)

                val localPort = punch.field("Local-Port")?.toIntOrNull()
                    ?: (activeDirectPorts[family] ?: config.directPort)
                activeDirectPorts[family] = localPort
                peerPort = punch.field("Port")?.toIntOrNull()
                    ?: throw ProtocolException("PUNCH-GO has no valid port")

                val portGuesses = if (punch.field("Path") != "Local") {
                    EdmPredictor.parsePortGuesses(punch.field("Port-Guesses")).filter { it != peerPort }
                } else {
                    emptyList()
                }
                if (portGuesses.isNotEmpty()) {
                    Log.i(TAG, "EDM Port-Guesses for $targetPeerId: $portGuesses")
                }

                updateConnecting(
                    "Opening a direct ${family.name.replace("IPV", "TCP")} connection (:$peerPort)."
                )

                try {
                    val bindToUnderlying = punch.field("Path") != "Local"
                    val primarySocket = if (portGuesses.isNotEmpty()) {
                        val (winningPort, winningSocket) = raceDirectWithEdmGuesses(
                            address = address,
                            exactPort = peerPort,
                            portGuesses = portGuesses,
                            localPort = localPort,
                            family = family,
                            peerId = targetPeerId,
                            bindToUnderlying = bindToUnderlying,
                        )
                        if (winningPort != peerPort) {
                            peerPort = winningPort
                            Log.i(TAG, "EDM predicted port $winningPort succeeded for $targetPeerId!")
                        }
                        winningSocket
                    } else {
                        openDirect(
                            address,
                            peerPort,
                            localPort,
                            family,
                            bindToUnderlying = bindToUnderlying,
                        )
                    }
                    direct = publishDirectSocket(generation, primarySocket)

                    break
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (error: Exception) {
                    directOpenFailures++
                    notifyCoordinatorPunchFailed(
                        targetPeerId,
                        error.message ?: error.javaClass.simpleName,
                    )
                    updateConnecting(directPunchRetryMessage(error))

                    Log.w(
                        TAG,
                        "Direct connection attempt $directOpenFailures failed; requesting a new punch on the active coordinator session",
                        error,
                    )

                    kotlinx.coroutines.delay(250)
                }
            }
        } finally {
            preDirectControlLiveness.cancel()
        }
        // Keep all endpoint mapping sockets in the port pool alive so mesh
        // peers and fallback punches have pre-warmed NAT/NAPT66 mappings ready.
        direct.soTimeout = 15_000
        val primaryP2p = PqCrypto.handshakeP2p(
            rawInput = direct.getInputStream(),
            rawOutput = direct.getOutputStream(),
            myPeerId = config.peerId,
            secret = config.secret,
            readControl = TcpPeerProtocol::readControl,
            writeControl = TcpPeerProtocol::writeControl,
        )
        val directInput = primaryP2p.input
        val directOutput = primaryP2p.output
        TcpPeerProtocol.writeControl(directOutput, ControlMessage("AUTH", linkedMapOf(
            "Peer-ID" to config.peerId,
            "Password" to config.secret,
        )))
        val peerInfo = TcpPeerProtocol.readControl(directInput)
        if (peerInfo.command != "AUTH") {
            throw ProtocolException("Direct peer handshake failed")
        }
        val remotePeerId = peerInfo.field("Peer-ID")
        if (remotePeerId != null && remotePeerId != targetPeerId) {
            throw ProtocolException("Direct peer identity mismatch: expected $targetPeerId, got $remotePeerId")
        }
        val peerPassword = peerInfo.field("Password").orEmpty()
        if (!MessageDigest.isEqual(peerPassword.toByteArray(Charsets.UTF_8), config.secret.toByteArray(Charsets.UTF_8))) {
            throw ProtocolException("Direct peer authentication failed")
        }

        updateConnecting("Negotiating VPN IPv4 and IPv6 addresses.")
        val addresses = negotiateAddresses(directInput, directOutput, config)
        currentAddressAssignment = addresses
        activeVpnConfig = config
        activeTunnelGeneration = generation
        secondaryAddressAssignments.clear()
        Log.i(
            TAG,
            "Negotiated overlay addresses: IPv4=${addresses.ipv4.hostAddress} " +
                "IPv6=${addresses.ipv6.hostAddress}"
        )

        Log.i(TAG, "Sending Overlay-Update to coordinator")

        writeCoordinatorControl(controlOutput, ControlMessage("OVERLAY-UPDATE", linkedMapOf(
            "Overlay-IPv4" to (addresses.ipv4.hostAddress ?: ""),
            "Overlay-IPv6" to (addresses.ipv6.hostAddress ?: ""),
        )))

        Log.i(TAG, "Overlay-Update sent to coordinator")
        writeCoordinatorControl(controlOutput, ControlMessage("PUNCH-SUCCESS", mapOf("Peer-ID" to targetPeerId)))
        val descriptor = establishTunnel(config, addresses)
            ?: throw IllegalStateException("Android refused to establish the VPN interface")
        val tunStreams = publishTunnel(generation, descriptor)
        direct.soTimeout = 0
        val status = if (family == DirectFamily.IPV6) ConnectionStatus.TCP6_DIRECT else ConnectionStatus.TCP4_DIRECT
        TcpPeerRuntime.update { it.copy(
            status = status, endpoint = formatEndpoint(address, peerPort),
            overlayIpv4 = addresses.ipv4.hostAddress ?: "-",
            overlayIpv6 = addresses.ipv6.hostAddress ?: "-",
            connectedAtMillis = System.currentTimeMillis(),
            detail = "Direct ${if (family == DirectFamily.IPV6) "TCP6" else "TCP4"} peer-to-peer tunnel active.",
        ) }
        updateNotification(status)

        coroutineScope {
            // Coalesce adjacent raw IP packets before handing them to TCP.
            // Packet boundaries remain self-described by the IP headers; the
            // short periodic flush only changes syscall/segment batching.
            val primaryDataOutput = BufferedOutputStream(
                directOutput,
                DIRECT_STREAM_BUFFER_BYTES,
            )
            val peerOutputs = ConcurrentHashMap<String, java.io.OutputStream>()
            peerOutputs[targetPeerId] = primaryDataOutput
            activePeerOutputs = peerOutputs
            meshSockets[targetPeerId] = direct
            meshSocketKeys[targetPeerId] = connectionKey(direct)
            meshEndpoints[targetPeerId] = formatSocketEndpoint(direct)
            meshCommitted.add(targetPeerId)
            updateConnectedUsing(
                targetPeerId,
                formatSocketEndpoint(direct),
                familyLabel(family),
            )
            val tunPackets = TunPacketSink(tunStreams.output)
            activeTunPacketSink = tunPackets
            val tunWriterJob = launch(Dispatchers.IO) {
                tunPackets.consume()
            }
            tunWriterJob.invokeOnCompletion { error ->
                if (error != null && error !is CancellationException && !disconnectRequested.get()) {
                    Log.e(
                        TAG,
                        "TUN writer stopped unexpectedly; closing the active primary direct socket to reconnect",
                        error,
                    )
                    val activePrimary = synchronized(meshAdoptionLock) {
                        directSocket ?: meshSockets[targetPeerId]
                    } ?: direct
                    closeQuietly(activePrimary)
                }
            }
            // Mesh peers may use either family independently of the primary
            // Exit Node connection. Keep one V6-only listener and one native
            // IPv4 listener available at the direct port.
            prepareDirectListener(activeDirectPorts[DirectFamily.IPV4] ?: config.directPort, DirectFamily.IPV4)
            prepareDirectListener(activeDirectPorts[DirectFamily.IPV6] ?: config.directPort, DirectFamily.IPV6)
            val passiveIpv4AcceptJob = launch(Dispatchers.IO) {
                acceptMeshConnections(
                    DirectFamily.IPV4,
                    config, advertisedIpv4, advertisedIpv6,
                    addresses.ipv6, peerOutputs, tunPackets,
                )
            }
            val passiveIpv6AcceptJob = launch(Dispatchers.IO) {
                acceptMeshConnections(
                    DirectFamily.IPV6,
                    config, advertisedIpv4, advertisedIpv6,
                    addresses.ipv6, peerOutputs, tunPackets,
                )
            }
            val ipv6UpgradeProbeJob = if (coordinator.inetAddress is Inet4Address) {
                launch(Dispatchers.IO) {
                    while (isActive && !disconnectRequested.get() && !destroyed && connectionGeneration.get() == generation) {
                        delay(30_000)
                        if (!isActive || disconnectRequested.get() || destroyed || connectionGeneration.get() != generation) break
                        val resolved = runCatching { resolveCoordinatorAddresses(config, physicalNetwork) }.getOrNull().orEmpty()
                        val hasCoordIpv6 = resolved.any { it is Inet6Address }
                        coordinatorHasIpv6 = hasCoordIpv6
                        if (!hasCoordIpv6) continue
                        val hasLocalIpv6 = !activeLocalIpv6.isNullOrBlank() || runCatching {
                            val ifaceName = physicalNetwork?.let(connectivityManager::getLinkProperties)?.interfaceName
                            ifaceName != null && NetworkInterface.getByName(ifaceName)?.inetAddresses?.toList().orEmpty()
                                .any { it is Inet6Address && TransportPolicy.isUsableIpv6(it) }
                        }.getOrDefault(false)
                        if (hasLocalIpv6) {
                            Log.i(TAG, "Coordinator AAAA resolved while control is on IPv4 and local IPv6 is available; upgrading control to IPv6")
                            restartForNetworkChange()
                            break
                        }
                    }
                }
            } else null
            val endpointMappingKeepaliveJob = launch(Dispatchers.IO) {
                val maintained = ConcurrentHashMap<Pair<DirectFamily, Int>, Pair<Socket, Job>>()
                try {
                    while (isActive) {
                        endpointMappingSockets.entries.forEach { (key, socket) ->
                            val current = maintained[key]
                            if (current == null || current.first !== socket || !current.second.isActive) {
                                current?.second?.cancel()
                                val job = launch(Dispatchers.IO) {
                                    val lastPongMs = java.util.concurrent.atomic.AtomicLong(android.os.SystemClock.elapsedRealtime())
                                    try {
                                        socket.soTimeout = 0
                                        coroutineScope {
                                            val readerJob = launch(Dispatchers.IO) {
                                                val (input, output) = endpointMappingStreams[socket]
                                                    ?: (socket.getInputStream() to socket.getOutputStream())
                                                while (isActive) {
                                                    val msg = TcpPeerProtocol.readControl(input)
                                                    when (msg.command) {
                                                        "PING" -> synchronized(socket) {
                                                            TcpPeerProtocol.writeControl(output, ControlMessage("PONG", msg.fields))
                                                        }
                                                        "PONG" -> lastPongMs.set(android.os.SystemClock.elapsedRealtime())
                                                        "BYE!" -> {
                                                            cleanByeSockets.add(socket)
                                                            synchronized(socket) {
                                                                TcpPeerProtocol.writeControl(output, ControlMessage("BYE-ACK"))
                                                                output.flush()
                                                            }
                                                            closeWithReset(socket)
                                                            break
                                                        }
                                                        "BYE-ACK" -> {
                                                            cleanByeSockets.add(socket)
                                                            byeAckSignals.remove("mapping:${key.first}:${key.second}")?.complete(Unit)
                                                            closeWithReset(socket)
                                                            break
                                                        }
                                                    }
                                                }
                                            }
                                            val pingJob = launch(Dispatchers.IO) {
                                                val output = endpointMappingStreams[socket]?.second ?: socket.getOutputStream()
                                                while (isActive) {
                                                    delay(15_000)
                                                    val sentAt = android.os.SystemClock.elapsedRealtime()
                                                    synchronized(socket) {
                                                        TcpPeerProtocol.writeControl(output, ControlMessage("PING"))
                                                    }
                                                    delay(10_000)
                                                    if (lastPongMs.get() < sentAt) {
                                                        throw java.net.SocketTimeoutException("Endpoint mapping PONG timeout")
                                                    }
                                                }
                                            }
                                            try {
                                                kotlinx.coroutines.selects.select<Unit> {
                                                    readerJob.onJoin { }
                                                    pingJob.onJoin { }
                                                }
                                            } finally {
                                                readerJob.cancel()
                                                pingJob.cancel()
                                            }
                                        }
                                        if (endpointMappingSockets[key] === socket) {
                                            throw java.io.EOFException("Endpoint mapping closed")
                                        }
                                    } catch (e: Throwable) {
                                        byeAckSignals.remove("mapping:${key.first}:${key.second}")?.complete(Unit)
                                        if (e is CancellationException) throw e
                                        if (disconnectRequested.get() || cleanByeSockets.contains(socket) || !isActive || coordinatorSocket?.takeUnless { it.isClosed } == null) {
                                            endpointMappingSockets.remove(key, socket)
                                            return@launch
                                        }
                                        if (endpointMappingSockets[key] === socket) {
                                            Log.w(TAG, "Endpoint mapping keepalive failed for ${familyLabel(key.first)} port=${key.second}: ${e.message}; refreshing")
                                            closeQuietly(socket)
                                            endpointMappingSockets.remove(key, socket)
                                            val refreshed = queryPublicEndpoint(
                                                config,
                                                key.first,
                                                physicalNetwork,
                                                bindPort = key.second,
                                                maxAttempts = 3,
                                            )
                                            if (!isActive || coordinatorSocket?.takeUnless { it.isClosed } == null) {
                                                return@launch
                                            }
                                            if (refreshed != null) {
                                                if (key.first == DirectFamily.IPV4) {
                                                    if (key.second == config.directPort || endpointIpv4 == null) {
                                                        endpointIpv4 = refreshed
                                                    }
                                                    upsertPortPool(ipv4PortPool, key.second, refreshed.port)
                                                } else {
                                                    if (key.second == config.directPort || endpointIpv6 == null) {
                                                        endpointIpv6 = refreshed
                                                    }
                                                    upsertPortPool(ipv6PortPool, key.second, refreshed.port)
                                                }
                                                runCatching {
                                                    writeCoordinatorControl(controlOutput, buildRegisterMessage())
                                                }.onFailure { regErr ->
                                                    Log.w(TAG, "Failed to publish refreshed endpoint mapping: ${regErr.message}")
                                                }
                                            }
                                        }
                                    }
                                }
                                maintained[key] = socket to job
                            }
                        }
                        maintained.entries.removeIf { (key, entry) ->
                            if (endpointMappingSockets[key] !== entry.first) {
                                entry.second.cancel()
                                true
                            } else {
                                false
                            }
                        }
                        delay(1_000)
                    }
                } finally {
                    maintained.values.forEach { it.second.cancel() }
                }
            }
            val coordinatorClockSyncJob = launch(Dispatchers.IO) {
                while (isActive) {
                    try {
                        writeCoordinatorControl(
                            controlOutput,
                            ControlMessage("PING", mapOf("T1" to System.currentTimeMillis().toString())),
                        )
                    } catch (_: Throwable) {
                        break
                    }
                    delay(15_000)
                }
            }
            val listInProgress = java.util.concurrent.atomic.AtomicBoolean(false)
            val listRequestedAt = java.util.concurrent.atomic.AtomicLong(0L)
            val devices = LinkedHashMap<String, NetworkDevice>()
            val underlayIpWatchJob = launch(Dispatchers.IO) {
                while (isActive) {
                    delay(2_000)
                    try {
                        sendUnderlayIpDeltaIfChanged()
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Throwable) {
                        Log.w(TAG, "Failed to send UPDATE-UNDERLAY-IPs: ${e.message}")
                        break
                    }
                }
            }
            val coordinatorListRefreshJob = launch(Dispatchers.IO) {
                while (isActive) {
                    if (!listInProgress.get()) {
                        synchronized(devices) { devices.clear() }
                        listInProgress.set(true)
                        listRequestedAt.set(android.os.SystemClock.elapsedRealtime())
                        try {
                            writeCoordinatorControl(
                                controlOutput,
                                ControlMessage("PEER-INFO", mapOf("Action" to "List-Request")),
                            )
                        } catch (_: Throwable) {
                            break
                        }
                    }
                    delay(DEVICE_REFRESH_INTERVAL_MS)
                }
            }
            val coordinatorControlJob = launch(Dispatchers.IO) {
                var expectedListCount = -1
                var receivedListCount = 0
                fun finalizeDeviceList() {
                    val snapshot = synchronized(devices) { devices.values.toList() }
                    val targetEntry = snapshot.firstOrNull { it.peerId == targetPeerId }
                    val directDead = synchronized(meshAdoptionLock) {
                        val s = directSocket
                        (s == null || s.isClosed) &&
                            meshSockets[targetPeerId]?.takeUnless { it.isClosed } == null
                    }
                    val lostPrimaryDirect = directDead &&
                        (targetEntry == null || targetEntry.transport == "-" || targetEntry.connectedUsing == "-")
                    val coordinatorAlive = isCoordinatorAlive()
                    val transitionedToNoDirect = lostPrimaryDirect && coordinatorAlive &&
                        (TcpPeerRuntime.state.value.status == ConnectionStatus.TCP4_DIRECT ||
                            TcpPeerRuntime.state.value.status == ConnectionStatus.TCP6_DIRECT)
                    TcpPeerRuntime.update { state ->
                        if (transitionedToNoDirect) {
                            state.copy(
                                status = ConnectionStatus.NO_DIRECT_CONNECTION,
                                endpoint = "-",
                                overlayIpv4 = "-",
                                overlayIpv6 = "-",
                                detail = "The direct connection was lost. Reconnecting.",
                                connectedAtMillis = null,
                                devices = snapshot.sortedWith(
                                    compareByDescending<NetworkDevice> { it.online }
                                        .thenBy { it.displayName.lowercase() },
                                ),
                            )
                        } else {
                            state.copy(
                                devices = snapshot.sortedWith(
                                    compareByDescending<NetworkDevice> { it.online }
                                        .thenBy { it.displayName.lowercase() },
                                ),
                            )
                        }
                    }
                    if (transitionedToNoDirect) {
                        closeTunnelOnly()
                        val staleMesh = synchronized(meshAdoptionLock) {
                            meshSocketKeys.remove(targetPeerId)
                            meshEndpoints.remove(targetPeerId)
                            meshCommitted.remove(targetPeerId)
                            meshSockets.remove(targetPeerId)
                        }
                        peerOutputs.remove(targetPeerId)
                        staleMesh?.let(::closeQuietly)
                        closeQuietly(directSocket)
                        directSocket = null
                        updateNotification(ConnectionStatus.NO_DIRECT_CONNECTION)
                        val sent = runCatching {
                            writeCoordinatorControl(
                                controlOutput,
                                ControlMessage("PUNCH-READY", mapOf("Peer-ID" to targetPeerId)),
                            )
                        }.isSuccess
                        if (!sent) {
                            closeQuietly(coordinatorSocket)
                            activePrimaryTunToPeer?.cancel()
                        }
                    }
                    listInProgress.set(false)
                    listRequestedAt.set(0L)
                    expectedListCount = -1
                    receivedListCount = 0
                }
                while (true) {
                    try {
                        coordinator.soTimeout = DEVICE_REFRESH_INTERVAL_MS.toInt()
                        val message = TcpPeerProtocol.readControl(controlInput)

                        when (message.command) {
                            "PUNCH-REQUEST" -> {
                                val requestedPeer = message.field("Peer-ID") ?: targetPeerId
                                if (!meshSockets.containsKey(requestedPeer)) {
                                    writeCoordinatorControl(
                                        controlOutput,
                                        ControlMessage("PUNCH-READY", mapOf("Peer-ID" to requestedPeer)),
                                    )
                                } else {
                                    Log.i(TAG, "Ignoring PUNCH-REQUEST for already-connected peer_id=$requestedPeer")
                                }
                            }
                            "PEER-INFO" -> when (message.field("Action")) {
                                "List" -> {
                                    val peerIds = message.fields.keys
                                        .filter { it.startsWith("Peer-") && it.endsWith("-Device-Name") }
                                        .map { it.removePrefix("Peer-").removeSuffix("-Device-Name") }
                                    for (devPeerId in peerIds) {
                                        val prefix = "Peer-$devPeerId-"
                                        val coordinatorOnline = message.field("${prefix}Online") == "yes"
                                        if (!coordinatorOnline && devPeerId != targetPeerId) {
                                            val staleSocket = synchronized(meshAdoptionLock) {
                                                meshSocketKeys.remove(devPeerId)
                                                meshEndpoints.remove(devPeerId)
                                                meshCommitted.remove(devPeerId)
                                                meshSockets.remove(devPeerId)
                                            }
                                            staleSocket?.let {
                                                peerOutputs.remove(devPeerId)
                                                closeQuietly(it)
                                            }
                                        }
                                        val activeSocket = synchronized(meshAdoptionLock) {
                                            val current = meshSockets[devPeerId]
                                            if (current != null && current.isClosed) {
                                                if (meshSockets.remove(devPeerId, current)) {
                                                    meshSocketKeys.remove(devPeerId)
                                                    meshEndpoints.remove(devPeerId)
                                                    meshCommitted.remove(devPeerId)
                                                }
                                                peerOutputs.remove(devPeerId)
                                                null
                                            } else {
                                                current
                                            }
                                        }
                                        val activeEndpoint = if (activeSocket != null) {
                                            meshEndpoints[devPeerId] ?: formatSocketEndpoint(activeSocket)
                                        } else {
                                            "-"
                                        }
                                        val devIpv4Port = message.field("${prefix}IPv4-Port")?.toIntOrNull()
                                            ?: message.field("${prefix}Mapped-IPv4-Port")?.toIntOrNull()
                                        val devIpv6Port = message.field("${prefix}IPv6-Port")?.toIntOrNull()
                                            ?: message.field("${prefix}Mapped-IPv6-Port")?.toIntOrNull()
                                            ?: message.field("${prefix}Port")?.toIntOrNull()
                                        val device = NetworkDevice(
                                            peerId = devPeerId,
                                            displayName = message.field("${prefix}Device-Name") ?: devPeerId,
                                            online = coordinatorOnline || activeSocket != null,
                                            role = message.field("${prefix}Role") ?: "Client",
                                            platform = message.field("${prefix}Platform") ?: "Unknown",
                                            transport = activeSocket?.let(::socketFamily) ?: "-",
                                            ipv4 = message.field("${prefix}IPv4").orEmpty().ifBlank { "-" },
                                            ipv6 = message.field("${prefix}IPv6").orEmpty().ifBlank { "-" },
                                            overlayIpv4 = message.field("${prefix}Overlay-IPv4").orEmpty().ifBlank { "-" },
                                            overlayIpv6 = message.field("${prefix}Overlay-IPv6").orEmpty().ifBlank { "-" },
                                            connectedUsing = activeEndpoint,
                                            port = message.field("${prefix}Port")?.toIntOrNull() ?: 7444,
                                            ipv4Port = devIpv4Port,
                                            ipv6Port = devIpv6Port,
                                        )
                                        synchronized(devices) { devices[devPeerId] = device }
                                        if (
                                            device.online &&
                                            device.peerId != config.peerId &&
                                            device.peerId != targetPeerId &&
                                            activeSocket == null &&
                                            shouldRequestMeshPunch(device.peerId)
                                        ) {
                                            Log.i(TAG, "Requesting mesh punch peer_id=${device.peerId} reason=no-direct-socket")
                                            writeCoordinatorControl(
                                                controlOutput,
                                                ControlMessage("PUNCH-READY", mapOf("Peer-ID" to device.peerId)),
                                            )
                                        }
                                    }
                                    finalizeDeviceList()
                                }

                                "Punch-Request" -> {
                                    val requestedPeer = message.field("Peer-ID") ?: targetPeerId
                                    if (!meshSockets.containsKey(requestedPeer)) {
                                        writeCoordinatorControl(
                                            controlOutput,
                                            ControlMessage(
                                                "PUNCH-READY",
                                                mapOf("Peer-ID" to requestedPeer),
                                            ),
                                        )
                                    } else {
                                        Log.i(
                                            TAG,
                                            "Ignoring stale punch request for connected peer_id=$requestedPeer",
                                        )
                                    }
                                }

                            }

                            "START-COORDINATOR-PROBE-SOCK" -> {
                                val probeFamily = message.field("Family")?.trim()?.uppercase().orEmpty().ifEmpty { "IPv4" }
                                val probePort = message.field("Port")?.toIntOrNull()?.takeIf { it in 1..65535 } ?: config.directPort
                                launch(Dispatchers.IO) {
                                    startCoordinatorProbeSocket(probeFamily, probePort)
                                }
                            }
                            "CLOSE-COORDINATOR-PROBE-SOCK" -> {
                                val probeFamily = message.field("Family")?.trim()?.uppercase().orEmpty().ifEmpty { "IPv4" }
                                val probePort = message.field("Port")?.toIntOrNull()?.takeIf { it in 1..65535 } ?: 0
                                closeCoordinatorProbeSocket(probeFamily, probePort)
                            }
                            "PEER-DISCONNECTED" -> {
                                val discPeer = message.field("Peer-ID")?.trim().orEmpty()
                                if (discPeer.isNotEmpty()) {
                                    Log.w(TAG, "Received PEER-DISCONNECTED peer_id=$discPeer; forcibly disconnecting peer")
                                    val stale = synchronized(meshAdoptionLock) {
                                        meshSocketKeys.remove(discPeer)
                                        meshEndpoints.remove(discPeer)
                                        meshCommitted.remove(discPeer)
                                        meshSockets.remove(discPeer)
                                    }
                                    peerOutputs.remove(discPeer)
                                    meshPunchActive.remove(discPeer)
                                    meshConnecting.remove(discPeer)
                                    meshReadySentAt.remove(discPeer)
                                    stale?.let(::closeQuietly)
                                    if (discPeer == targetPeerId) {
                                        directSocket?.let(::closeQuietly)
                                        directSocket = null
                                        closeTunnelOnly()
                                        TcpPeerRuntime.update { state ->
                                            val updatedDevices = state.devices.map { d ->
                                                if (d.peerId == discPeer) d.copy(online = false, connectedUsing = "-", transport = "-") else d
                                            }
                                            if (state.status == ConnectionStatus.TCP6_DIRECT || state.status == ConnectionStatus.TCP4_DIRECT) {
                                                state.copy(
                                                    status = ConnectionStatus.NO_DIRECT_CONNECTION,
                                                    endpoint = "-",
                                                    overlayIpv4 = "-",
                                                    overlayIpv6 = "-",
                                                    connectedAtMillis = null,
                                                    detail = "The direct connection was lost. Reconnecting.",
                                                    devices = updatedDevices,
                                                )
                                            } else {
                                                state.copy(devices = updatedDevices)
                                            }
                                        }
                                        updateNotification(ConnectionStatus.NO_DIRECT_CONNECTION)
                                    } else {
                                        TcpPeerRuntime.update { state ->
                                            state.copy(
                                                devices = state.devices.map { d ->
                                                    if (d.peerId == discPeer) d.copy(online = false, connectedUsing = "-", transport = "-") else d
                                                },
                                            )
                                        }
                                    }
                                }
                            }

                            "CONNECTION-DIED!!" -> {
                                val diedPeer = message.field("Peer-ID") ?: ""
                                val diedReason = message.field("Reason").orEmpty().ifBlank { "remote peer reported drop" }
                                Log.w(TAG, "Received CONNECTION-DIED!! peer_id=$diedPeer reason=$diedReason")
                                if (diedPeer.isNotEmpty() && diedPeer == targetPeerId) {
                                    val stale = synchronized(meshAdoptionLock) {
                                        meshSocketKeys.remove(diedPeer)
                                        meshEndpoints.remove(diedPeer)
                                        meshCommitted.remove(diedPeer)
                                        meshSockets.remove(diedPeer)
                                    }
                                    peerOutputs.remove(diedPeer)
                                    if (stale != null) {
                                        val rstAddr = stale.inetAddress?.hostAddress?.substringBefore('%').orEmpty()
                                        val rstPort = stale.port
                                        if (rstAddr.isNotEmpty() && rstPort in 1..65535) {
                                            lastRstEndpoints[diedPeer] = rstAddr to rstPort
                                        }
                                        closeQuietly(stale)
                                    }
                                    directSocket?.let {
                                        val rstAddr = it.inetAddress?.hostAddress?.substringBefore('%').orEmpty()
                                        val rstPort = it.port
                                        if (rstAddr.isNotEmpty() && rstPort in 1..65535) {
                                            lastRstEndpoints[diedPeer] = rstAddr to rstPort
                                        }
                                        closeQuietly(it)
                                    }
                                    directSocket = null
                                    meshReadySentAt.remove(diedPeer)
                                    val rotateFamily = if (stale?.localAddress is Inet6Address || (stale == null && TcpPeerRuntime.state.value.endpoint.startsWith("["))) {
                                        DirectFamily.IPV6
                                    } else {
                                        DirectFamily.IPV4
                                    }
                                    val nextPort = rotateDirectPort(rotateFamily, activeDirectPorts[rotateFamily] ?: 7444, "connection-died")
                                    prepareDirectListener(nextPort, rotateFamily)
                                    val coordinatorAlive = isCoordinatorAlive()
                                    if (coordinatorAlive && !disconnectRequested.get() && !destroyed && activeServiceInstance.get() === this@TcpPeerVpnService) {
                                        closeTunnelOnly()
                                        TcpPeerRuntime.update { state ->
                                            val updatedDevices = state.devices.map { d ->
                                                if (d.peerId == diedPeer) d.copy(connectedUsing = "-", transport = "-") else d
                                            }
                                            if (state.status == ConnectionStatus.TCP6_DIRECT || state.status == ConnectionStatus.TCP4_DIRECT) {
                                                state.copy(
                                                    status = ConnectionStatus.NO_DIRECT_CONNECTION,
                                                    endpoint = "-",
                                                    overlayIpv4 = "-",
                                                    overlayIpv6 = "-",
                                                    connectedAtMillis = null,
                                                    detail = "The direct connection was lost. Reconnecting.",
                                                    devices = updatedDevices,
                                                )
                                            } else {
                                                state.copy(devices = updatedDevices)
                                            }
                                        }
                                        updateNotification(ConnectionStatus.NO_DIRECT_CONNECTION)
                                        Log.i(TAG, "Sending PUNCH-READY for peer_id=$diedPeer after CONNECTION-DIED!! (keeping coordinator session)")
                                        runCatching {
                                            writeCoordinatorControl(
                                                controlOutput,
                                                ControlMessage("PUNCH-READY", mapOf("Peer-ID" to diedPeer)),
                                            )
                                        }.onFailure { writeError ->
                                            Log.w(TAG, "Failed to send PUNCH-READY after CONNECTION-DIED!!; reconnecting coordinator", writeError)
                                            closeQuietly(coordinatorSocket)
                                            activePrimaryTunToPeer?.cancel()
                                        }
                                    }
                                } else if (diedPeer.isNotEmpty()) {
                                    val stale = synchronized(meshAdoptionLock) {
                                        meshSocketKeys.remove(diedPeer)
                                        meshEndpoints.remove(diedPeer)
                                        meshCommitted.remove(diedPeer)
                                        meshSockets.remove(diedPeer)
                                    }
                                    peerOutputs.remove(diedPeer)
                                    stale?.let(::closeQuietly)
                                    updateConnectedUsing(diedPeer, "-", "-")
                                }
                            }

                            "PUNCH-GO" -> {
                                val punchPeer = message.field("Peer-ID")
                                val punchAddr = message.field("Address")?.substringBefore('%')
                                val punchPort = message.field("Port")
                                val punchLocalPort = message.field("Local-Port")
                                if (punchPeer != null && punchAddr != null && punchPort != null) {
                                    meshPeerByEndpoint["$punchAddr:$punchPort"] = punchPeer
                                }
                                val punchFamily = message.field("Family").orEmpty().ifBlank { "TCP" }
                                Log.i(
                                    TAG,
                                    "Received PUNCH-GO peer_id=$punchPeer family=$punchFamily " +
                                        "local_port=$punchLocalPort remote=$punchAddr:$punchPort " +
                                        "hasSocket=${punchPeer != null && meshSockets.containsKey(punchPeer)} " +
                                        "punchActive=${punchPeer != null && meshPunchActive.contains(punchPeer)}",
                                )
                                val punchTransport = when (punchFamily) {
                                    "IPv6", "TCP6" -> "TCP6"
                                    "IPv4", "TCP4" -> "TCP4"
                                    else -> punchFamily
                                }
                                if (punchPeer != null && meshPunchActive.add(punchPeer)) {
                                    if (punchPeer == targetPeerId) {
                                        TcpPeerRuntime.update { state ->
                                            if (state.status == ConnectionStatus.NO_DIRECT_CONNECTION) {
                                                state.copy(detail = "Opening a direct $punchTransport connection (:$punchPort).")
                                            } else {
                                                state
                                            }
                                        }
                                    }
                                    meshReadySentAt.remove(punchPeer)
                                    val punchFinished = AtomicBoolean(false)
                                    val releasePunchActive = {
                                        if (punchFinished.compareAndSet(false, true) && connectionGeneration.get() == generation) {
                                            meshPunchActive.remove(punchPeer)
                                        }
                                    }
                                    launch {
                                        try {
                                            connectMeshPeer(
                                                message, config, advertisedIpv4, advertisedIpv6,
                                                addresses.ipv6, peerOutputs, tunPackets,
                                                onPunchFinished = releasePunchActive,
                                            )
                                        } finally {
                                            releasePunchActive()
                                            if (
                                                punchPeer == targetPeerId &&
                                                !disconnectRequested.get() &&
                                                !destroyed &&
                                                connectionGeneration.get() == generation &&
                                                activeServiceInstance.get() === this@TcpPeerVpnService
                                            ) {
                                                val stillDead = synchronized(meshAdoptionLock) {
                                                    meshSockets[punchPeer]?.takeUnless { it.isClosed } == null &&
                                                        directSocket?.takeUnless { it.isClosed } == null
                                                }
                                                if (stillDead) {
                                                    delay(300)
                                                    runCatching {
                                                        writeCoordinatorControl(
                                                            controlOutput,
                                                            ControlMessage("PUNCH-READY", mapOf("Peer-ID" to punchPeer)),
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                    }
                                } else if (punchPeer != null) {
                                    Log.w(TAG, "Ignoring PUNCH-GO peer_id=$punchPeer because meshPunchActive=true")
                                }
                            }

                            "PING", "KEEPALIVE" -> {
                                writeCoordinatorControl(
                                    controlOutput,
                                    ControlMessage("PONG"),
                                )
                            }

                            "PONG" -> recordCoordPong(message)

                            "BYE!" -> {
                                cleanByeSockets.add(coordinator)
                                writeCoordinatorControl(
                                    controlOutput,
                                    ControlMessage("BYE-ACK"),
                                )
                                closeWithReset(coordinator)
                                throw ProtocolException("Coordinator closed with BYE!")
                            }

                            "BYE-ACK" -> {
                                Log.i(TAG, "Received BYE-ACK from coordinator")
                                cleanByeSockets.add(coordinator)
                                byeAckSignals.remove("coordinator")?.complete(Unit)
                                closeWithReset(coordinator)
                                if (disconnectRequested.get()) {
                                    break
                                }
                                throw CancellationException("Coordinator BYE-ACK received")
                            }

                            "AUTH-ERROR", "DISCONNECT" -> {
                                throw ProtocolException(
                                    message.field("Reason")
                                        ?: "Coordinator disconnected",
                                )
                            }

                            "ERROR" -> {
                                val reason = message.field("Reason")
                                    ?: "Coordinator rejected the mesh request"
                                // Once the primary tunnel is established, coordinator
                                // errors belong to optional mesh attempts.  A peer with
                                // no compatible endpoint must not tear down the healthy
                                // Exit Node connection and the entire Android VPN.
                                meshConnecting.clear()
                                meshReadySentAt.clear()
                                lastRstEndpoints.clear()
                                Log.w(TAG, "Mesh request rejected by coordinator: $reason")
                            }
                        }
                    } catch (_: SocketTimeoutException) {
                        // A partial directory response used to leave
                        // listInProgress set forever.  From that point this
                        // worker only performed timed reads and sent no more
                        // control traffic, so the coordinator expired an
                        // otherwise open session and the UI/data plane became
                        // half-alive.  Prove bidirectional liveness on every
                        // idle interval and abandon only the stale directory
                        // transaction, allowing the next loop to request a
                        // complete snapshot again.
                        writeCoordinatorControl(
                            controlOutput,
                            ControlMessage("PING"),
                        )
                        if (
                            listInProgress.get() &&
                            android.os.SystemClock.elapsedRealtime() - listRequestedAt.get() >=
                                COORDINATOR_LIST_STALE_MS
                        ) {
                            Log.w(TAG, "Coordinator peer list did not finish; requesting a fresh snapshot")
                            listInProgress.set(false)
                            listRequestedAt.set(0L)
                            devices.clear()
                        }
                    }
                }
            }
            coordinatorControlJob.invokeOnCompletion { error ->
                coordinatorDead.set(true)
                coordinatorListRefreshJob.cancel()
                underlayIpWatchJob.cancel()
                byeAckSignals.remove("coordinator")?.complete(Unit)
                if (error != null && error !is CancellationException) {
                    // java.io blocking reads do not observe coroutine
                    // cancellation. Without closing this socket, peerToTun can
                    // remain inside readData(), continue answering TPCP
                    // keepalives, and keep the service looking connected after
                    // the control plane and TUN writer have already died.
                    Log.e(
                        TAG,
                        "Coordinator control worker stopped; closing the primary direct socket to reconnect",
                        error,
                    )
                    closeQuietly(direct)
                    closeQuietly(coordinator)
                    activePrimaryTunToPeer?.cancel()
                    closeQuietly(tunStreams.input)
                } else if (!disconnectRequested.get() && !destroyed) {
                    closeQuietly(direct)
                    closeQuietly(coordinator)
                    activePrimaryTunToPeer?.cancel()
                    closeQuietly(tunStreams.input)
                }
            }

            try {
                exchangePackets(
                    config,
                    generation,
                    controlOutput,
                    tunStreams.input,
                    direct,
                    BufferedInputStream(directInput, DIRECT_STREAM_BUFFER_BYTES),
                    primaryDataOutput,
                    addresses.ipv6,
                    targetPeerId,
                    peerOutputs,
                    tunPackets,
                )
                while (
                    isCoordinatorAlive() &&
                    !disconnectRequested.get() &&
                    !destroyed &&
                    connectionGeneration.get() == generation
                ) {
                    val activeDirect = synchronized(meshAdoptionLock) {
                        meshSockets[targetPeerId]?.takeUnless { it.isClosed }
                    }
                    val activeOut = peerOutputs[targetPeerId]
                    if (activeDirect == null || activeOut == null) {
                        delay(200)
                        continue
                    }
                    val recoveredFamily = if (activeDirect.localAddress is Inet6Address) DirectFamily.IPV6 else DirectFamily.IPV4
                    val recoveredEndpoint = formatSocketEndpoint(activeDirect)
                    val recoveredDescriptor = establishTunnel(config, addresses)
                    if (recoveredDescriptor == null) {
                        Log.w(TAG, "Android refused to re-establish VPN tunnel on recovered primary socket")
                        delay(500)
                        continue
                    }
                    val recoveredStreams = publishTunnel(generation, recoveredDescriptor, tunPackets)
                    updateConnectedUsing(targetPeerId, recoveredEndpoint, familyLabel(recoveredFamily))
                    Log.i(TAG, "Re-established VPN tunnel on recovered primary socket $recoveredEndpoint (coordinator kept alive)")
                    try {
                        exchangePackets(
                            config,
                            generation,
                            controlOutput,
                            recoveredStreams.input,
                            activeDirect,
                            BufferedInputStream(activeDirect.getInputStream(), DIRECT_STREAM_BUFFER_BYTES),
                            activeOut,
                            addresses.ipv6,
                            targetPeerId,
                            peerOutputs,
                            tunPackets,
                            runPeerToTun = false,
                            runLiveness = false,
                            runAddressRefresh = false,
                        )
                    } catch (error: Exception) {
                        if (error is CancellationException) throw error
                        Log.w(TAG, "Recovered primary exchangePackets ended; waiting for next re-punch", error)
                    } finally {
                        closeQuietly(recoveredStreams.input)
                        closeTunnelOnly()
                    }
                }
            } finally {
                coordinatorDead.set(true)
                closeDirectListeners()
                if (!disconnectRequested.get()) {
                    val toClose = synchronized(meshAdoptionLock) {
                        meshSockets.values.toList().also {
                            meshSockets.clear()
                            meshSocketKeys.clear()
                            meshEndpoints.clear()
                            meshCommitted.clear()
                        }
                    }
                    toClose.forEach(::closeQuietly)
                    coordinatorControlJob.cancel()
                    closeQuietly(coordinator)
                }
                ipv6UpgradeProbeJob?.cancel()
                endpointMappingKeepaliveJob.cancel()
                closeEndpointMappingSockets()
                passiveIpv4AcceptJob.cancel()
                passiveIpv6AcceptJob.cancel()
                tunPackets.close()
                tunWriterJob.cancel()
                closeQuietly(tunStreams.input)
                closeQuietly(tunStreams.output)
            }
        }
    }

    private suspend fun connectMeshPeer(
        punch: ControlMessage,
        config: VpnConfiguration,
        advertisedIpv4: String,
        advertisedIpv6: String,
        overlayIpv6: Inet6Address,
        peerOutputs: ConcurrentHashMap<String, java.io.OutputStream>,
        tunPackets: TunPacketSink,
        onPunchFinished: () -> Unit = {},
    ) {
        val peerId = punch.field("Peer-ID") ?: return
        if (peerId == config.peerId || meshSockets.containsKey(peerId)) {
            Log.w(TAG, "Skipping connectMeshPeer peer_id=$peerId self=${peerId == config.peerId} hasSocket=${meshSockets.containsKey(peerId)}")
            return
        }
        meshConnecting.add(peerId)
        val family = when (punch.field("Family")) {
            "IPv6" -> DirectFamily.IPV6
            "IPv4" -> DirectFamily.IPV4
            else -> return
        }
        val address = InetAddress.getByName(punch.field("Address") ?: return)
        val port = punch.field("Port")?.toIntOrNull() ?: return
        val traversal = "Simultaneous-Open"
        val bindToUnderlying = punch.field("Path") != "Local"
        val punchDelayMillis = computePunchDelayMs(punch)
        if (punchDelayMillis > 0) delay(punchDelayMillis)
        val activeLocalPort = punch.field("Local-Port")?.toIntOrNull()
            ?: (activeDirectPorts[family] ?: config.directPort)
        val portGuesses = if (punch.field("Path") != "Local") {
            EdmPredictor.parsePortGuesses(punch.field("Port-Guesses")).filter { it != port }
        } else {
            emptyList()
        }
        if (peerId == config.targetPeerId) {
            TcpPeerRuntime.update { state ->
                if (state.status == ConnectionStatus.NO_DIRECT_CONNECTION) {
                    state.copy(detail = "Opening a direct ${family.name.replace("IPV", "TCP")} connection (:$port).")
                } else {
                    state
                }
            }
        }
        val socket = try {
            directPunchMutex.withLock {
                Log.i(
                    TAG,
                    "Mesh attempt peer_id=$peerId family=${familyLabel(family)} traversal=$traversal " +
                        "initiated=true local_port=$activeLocalPort remote=${formatEndpoint(address, port)}" +
                        if (portGuesses.isNotEmpty()) " edm_guesses=${portGuesses.size}" else "",
                )
                if (portGuesses.isNotEmpty()) {
                    val (winningPort, winningSocket) = raceDirectWithEdmGuesses(
                        address = address,
                        exactPort = port,
                        portGuesses = portGuesses,
                        localPort = activeLocalPort,
                        family = family,
                        peerId = peerId,
                        bindToUnderlying = bindToUnderlying,
                    )
                    if (winningPort != port) {
                        Log.i(TAG, "EDM predicted port $winningPort succeeded for $peerId!")
                    }
                    winningSocket
                } else {
                    openActiveDirect(address, port, activeLocalPort, family, peerId, bindToUnderlying)
                }
            }
        } catch (error: Exception) {
            Log.w(TAG, "Direct mesh connection to $peerId failed", error)
            meshReadySentAt.remove(peerId)
            if (!disconnectRequested.get()) {
                notifyCoordinatorPunchFailed(peerId, error.message ?: "direct mesh connection failed")
            }
            if (peerId == config.targetPeerId && !disconnectRequested.get()) {
                val failures = (meshReconnectFailures[peerId] ?: 0) + 1
                meshReconnectFailures[peerId] = failures
                TcpPeerRuntime.update { state ->
                    if (state.status == ConnectionStatus.NO_DIRECT_CONNECTION) {
                        state.copy(detail = directPunchRetryMessage(error))
                    } else {
                        state
                    }
                }
            }
            meshConnecting.remove(peerId)
            prepareDirectListener(activeDirectPorts[family] ?: config.directPort, family)
            return
        }
        try {
            socket.soTimeout = 15_000
            val meshP2p = PqCrypto.handshakeP2p(
                rawInput = BufferedInputStream(socket.getInputStream(), DIRECT_STREAM_BUFFER_BYTES),
                rawOutput = socket.getOutputStream(),
                myPeerId = config.peerId,
                secret = config.secret,
                readControl = TcpPeerProtocol::readControl,
                writeControl = TcpPeerProtocol::writeControl,
            )
            val input = meshP2p.input
            val output = meshP2p.output
            TcpPeerProtocol.writeControl(output, ControlMessage("AUTH", linkedMapOf(
                "Peer-ID" to config.peerId,
                "Password" to config.secret,
            )))
            val peerInfo = TcpPeerProtocol.readControl(input)
            if (peerInfo.command != "AUTH") {
                throw ProtocolException("Direct mesh peer handshake failed")
            }
            val remotePeerId = peerInfo.field("Peer-ID")
            if (remotePeerId != null && remotePeerId != peerId) {
                throw ProtocolException("Direct mesh peer identity mismatch: expected $peerId, got $remotePeerId")
            }
            val peerPassword = peerInfo.field("Password").orEmpty()
            if (!MessageDigest.isEqual(peerPassword.toByteArray(Charsets.UTF_8), config.secret.toByteArray(Charsets.UTF_8))) {
                throw ProtocolException("Direct mesh peer authentication failed")
            }
            // The handshake timeout must not become an idle lifetime for the
            // established raw-IP stream. Leaving 15 seconds here caused every
            // quiet mesh connection to be closed and punched again forever.
            socket.soTimeout = 0
            if (!adoptMeshSocket(peerId, socket, output, peerOutputs, initiated = true)) return
            onPunchFinished()
            val establishedAtMs = android.os.SystemClock.elapsedRealtime()
            val lastRx = AtomicLong(System.nanoTime())
            val lastPong = AtomicLong(System.nanoTime())
            val (liveness, keepalive) = launchDataPlaneLivenessAndKeepalive(
                scope = serviceScope,
                label = "Mesh peer_id=$peerId",
                socket = socket,
                output = output,
                lastPong = lastPong,
            )
            val secondaryRefresh = launchSecondaryExitNodeRefresh(peerId, output)
            try {
                while (true) {
                    val packet = TcpPeerProtocol.readData(
                        input,
                        output,
                        { lastRx.set(System.nanoTime()) },
                        { lastPong.set(System.nanoTime()) },
                        addrControl = { message ->
                            if (message.command == "BYE!" || message.command == "BYE-ACK") {
                                handleDataPlaneByeControl(peerId, socket, output, message, config.peerId)
                            } else {
                                handleSecondaryAddrControl(peerId, message)
                            }
                        },
                    ) { command, identifier, timestamp ->
                        handleTppControl(peerId, command, identifier)
                    }
                    commitMeshSocket(peerId, socket)
                    processInboundPacket(packet, peerId, overlayIpv6, output, tunPackets)
                }
            } finally {
                byeAckSignals.remove(peerId)?.complete(Unit)
                secondaryRefresh?.cancel()
                liveness.cancel()
                keepalive.cancel()
                peerOutputs.remove(peerId, output)
                val removed = synchronized(meshAdoptionLock) {
                    if (meshSockets.remove(peerId, socket)) {
                        meshSocketKeys.remove(peerId)
                        meshEndpoints.remove(peerId)
                        meshCommitted.remove(peerId)
                        true
                    } else {
                        false
                    }
                }
                if (removed) {
                    updateConnectedUsing(peerId, "-", "-")
                    if (peerId == config.targetPeerId && !disconnectRequested.get()) {
                        Log.w(TAG, "Primary exit node mesh socket removed for $peerId; closing directSocket to reconnect")
                        closeQuietly(directSocket)
                    } else if (!cleanByeSockets.remove(socket) && !disconnectRequested.get() && !destroyed) {
                        val elapsedMs = android.os.SystemClock.elapsedRealtime() - establishedAtMs
                        val dropReason = if (elapsedMs < 15_000L) "mesh-outbound-early-close" else "mesh-outbound-reset-or-drop"
                        recoverDeadMeshPeer(peerId, socket, family, config.directPort, dropReason)
                    }
                }
            }
        } catch (error: Exception) {
            Log.w(TAG, "Direct mesh connection to $peerId closed", error)
        } finally {
            meshConnecting.remove(peerId)
            meshReadySentAt.remove(peerId)
            closeQuietly(socket)
            prepareDirectListener(activeLocalPort, family)
        }
    }

    private suspend fun acceptMeshConnections(
        family: DirectFamily,
        config: VpnConfiguration,
        advertisedIpv4: String,
        advertisedIpv6: String,
        overlayIpv6: Inet6Address,
        peerOutputs: ConcurrentHashMap<String, java.io.OutputStream>,
        tunPackets: TunPacketSink,
    ) = coroutineScope {
        while (currentCoroutineContext().isActive) {
            val socket = try {
                acceptPassiveDirect(family)
            } catch (_: SocketTimeoutException) {
                continue
            } catch (error: Exception) {
                val listenerActive = synchronized(directListeners) {
                    directListeners[family]?.isClosed == false
                }
                if (!currentCoroutineContext().isActive) break
                if (!listenerActive) {
                    delay(100)
                    continue
                }
                Log.w(TAG, "${familyLabel(family)} passive accept failed; listener remains active", error)
                delay(100)
                continue
            }
            launch(Dispatchers.IO) {
                handleAcceptedMeshSocket(
                    socket, config, advertisedIpv4, advertisedIpv6,
                    overlayIpv6, peerOutputs, tunPackets,
                )
            }
        }
    }

    private fun handleAcceptedMeshSocket(
        socket: Socket,
        config: VpnConfiguration,
        advertisedIpv4: String,
        advertisedIpv6: String,
        overlayIpv6: Inet6Address,
        peerOutputs: ConcurrentHashMap<String, java.io.OutputStream>,
        tunPackets: TunPacketSink,
    ) {
        var peerId = "unknown"
        var output: java.io.OutputStream? = null
        try {
            socket.soTimeout = 15_000
            val acceptedP2p = PqCrypto.handshakeP2p(
                rawInput = BufferedInputStream(socket.getInputStream(), DIRECT_STREAM_BUFFER_BYTES),
                rawOutput = socket.getOutputStream(),
                myPeerId = config.peerId,
                secret = config.secret,
                readControl = TcpPeerProtocol::readControl,
                writeControl = TcpPeerProtocol::writeControl,
            )
            val input = acceptedP2p.input
            output = acceptedP2p.output
            val remoteHost = socket.inetAddress?.hostAddress?.substringBefore('%').orEmpty()
            val remotePort = socket.port
            val peerInfo = TcpPeerProtocol.readControl(input)
            if (peerInfo.command != "AUTH") {
                throw ProtocolException("Accepted mesh peer handshake failed")
            }
            val remotePeerId = peerInfo.field("Peer-ID").orEmpty()
            if (remotePeerId.isEmpty()) {
                throw ProtocolException("Accepted mesh peer did not provide Peer-ID")
            }
            peerId = remotePeerId
            val peerPassword = peerInfo.field("Password").orEmpty()
            if (!MessageDigest.isEqual(peerPassword.toByteArray(Charsets.UTF_8), config.secret.toByteArray(Charsets.UTF_8))) {
                throw ProtocolException("Accepted mesh peer authentication failed: invalid password for $peerId")
            }
            TcpPeerProtocol.writeControl(output, ControlMessage("AUTH", linkedMapOf(
                "Peer-ID" to config.peerId,
                "Password" to config.secret,
            )))
            if (remotePort > 0) {
                meshPeerByEndpoint["$remoteHost:$remotePort"] = peerId
            }
            // Keep the established mesh stream blocking indefinitely after
            // the bounded handshake, matching the primary direct connection.
            socket.soTimeout = 0
            if (!adoptMeshSocket(peerId, socket, output, peerOutputs, initiated = false)) return
            val establishedAtMs = android.os.SystemClock.elapsedRealtime()
            val lastRx = AtomicLong(System.nanoTime())
            val lastPong = AtomicLong(System.nanoTime())
            val (liveness, keepalive) = launchDataPlaneLivenessAndKeepalive(
                scope = serviceScope,
                label = "Accepted mesh peer_id=$peerId",
                socket = socket,
                output = output,
                lastPong = lastPong,
            )
            val secondaryRefresh = launchSecondaryExitNodeRefresh(peerId, output)
            try {
                while (true) {
                    val packet = TcpPeerProtocol.readData(
                        input,
                        output,
                        { lastRx.set(System.nanoTime()) },
                        { lastPong.set(System.nanoTime()) },
                        addrControl = { message ->
                            if (message.command == "BYE!" || message.command == "BYE-ACK") {
                                handleDataPlaneByeControl(peerId, socket, output, message, config.peerId)
                            } else {
                                handleSecondaryAddrControl(peerId, message)
                            }
                        },
                    ) { command, identifier, timestamp ->
                        handleTppControl(peerId, command, identifier)
                    }
                    commitMeshSocket(peerId, socket)
                    processInboundPacket(packet, peerId, overlayIpv6, output, tunPackets)
                }
            } finally {
                byeAckSignals.remove(peerId)?.complete(Unit)
                secondaryRefresh?.cancel()
                liveness.cancel()
                keepalive.cancel()
                val meshFamily = if (socket.localAddress is Inet6Address) DirectFamily.IPV6 else DirectFamily.IPV4
                val wasCleanBye = cleanByeSockets.remove(socket)
                if (!wasCleanBye && !disconnectRequested.get() && !destroyed && peerId != config.targetPeerId) {
                    val elapsedMs = android.os.SystemClock.elapsedRealtime() - establishedAtMs
                    val dropReason = if (elapsedMs < 15_000L) "mesh-inbound-early-close" else "mesh-inbound-reset-or-drop"
                    recoverDeadMeshPeer(peerId, socket, meshFamily, config.directPort, dropReason)
                }
            }
        } catch (error: Exception) {
            if (!cleanByeSockets.contains(socket) && !disconnectRequested.get()) {
                Log.w(
                    TAG,
                    "Mesh accepted socket closed peer_id=$peerId family=${socketFamily(socket)} " +
                        "socket=${socketToken(socket)} local=${socket.localSocketAddress} " +
                        "remote=${socket.remoteSocketAddress} reason=${error.message}",
                    error,
                )
            }
        } finally {
            output?.let { peerOutputs.remove(peerId, it) }
            val removed = synchronized(meshAdoptionLock) {
                if (meshSockets.remove(peerId, socket)) {
                    meshSocketKeys.remove(peerId)
                    meshEndpoints.remove(peerId)
                    meshCommitted.remove(peerId)
                    true
                } else {
                    false
                }
            }
            if (removed) {
                updateConnectedUsing(peerId, "-", "-")
                if (peerId == config.targetPeerId && !disconnectRequested.get()) {
                    Log.w(TAG, "Primary exit node accepted socket removed for $peerId; closing directSocket to reconnect")
                    closeQuietly(directSocket)
                }
            }
            meshConnecting.remove(peerId)
            meshReadySentAt.remove(peerId)
            closeQuietly(socket)
        }
    }

    private fun adoptMeshSocket(
        peerId: String,
        socket: Socket,
        output: java.io.OutputStream,
        peerOutputs: ConcurrentHashMap<String, java.io.OutputStream>,
        initiated: Boolean,
    ): Boolean {
        val key = connectionKey(socket)
        var replaced: Socket? = null
        synchronized(meshAdoptionLock) {
            val current = meshSockets[peerId]
            val currentKey = meshSocketKeys[peerId]
            if (disconnectRequested.get() || destroyed || coordinatorDead.get()) {
                Log.i(
                    TAG,
                    "Mesh socket rejected peer_id=$peerId family=${socketFamily(socket)} " +
                        "socket=${socketToken(socket)} reason=session-closing",
                )
                closeQuietly(socket)
                return false
            }
            if (
                current != null && currentKey != null &&
                (peerId in meshCommitted || key >= currentKey)
            ) {
                Log.i(
                    TAG,
                    "Mesh socket rejected peer_id=$peerId family=${socketFamily(socket)} " +
                        "socket=${socketToken(socket)} initiated=$initiated local=${socket.localSocketAddress} " +
                        "remote=${socket.remoteSocketAddress} reason=${if (peerId in meshCommitted) "current-owner-has-data" else "deterministic-loser"} " +
                        "winner_key=$currentKey loser_key=$key",
                )
                closeQuietly(socket)
                return false
            }
            replaced = current
            meshSockets[peerId] = socket
            meshSocketKeys[peerId] = key
            meshEndpoints[peerId] = formatSocketEndpoint(socket)
            peerOutputs[peerId] = output
        }
        replaced?.takeUnless { it === socket }?.let {
            Log.i(
                TAG,
                "Mesh socket replaced peer_id=$peerId old_socket=${socketToken(it)} " +
                    "new_socket=${socketToken(socket)} reason=deterministic-winner",
            )
            closeQuietly(it)
        }
        Log.i(
            TAG,
            "Mesh socket adopted peer_id=$peerId family=${socketFamily(socket)} " +
                "socket=${socketToken(socket)} initiated=$initiated local=${socket.localSocketAddress} " +
                "remote=${socket.remoteSocketAddress} key=$key",
        )
        socket.soTimeout = 0
        updateConnectedUsing(peerId, formatSocketEndpoint(socket), socketFamily(socket))
        meshReadySentAt.remove(peerId)
        lastRstEndpoints.remove(peerId)
        notifyCoordinatorPunchSuccess(peerId)
        return true
    }

    private fun shouldRequestMeshPunch(peerId: String): Boolean {
        meshConnecting.add(peerId)
        if (meshPunchActive.contains(peerId)) return false
        val now = android.os.SystemClock.elapsedRealtime()
        val previous = meshReadySentAt[peerId]
        if (previous != null && now - previous < MESH_PUNCH_RETRY_MS) return false
        meshReadySentAt[peerId] = now
        return true
    }

    private fun commitMeshSocket(peerId: String, socket: Socket) {
        synchronized(meshAdoptionLock) {
            if (meshSockets[peerId] === socket) meshCommitted.add(peerId)
        }
    }

    private fun updateConnectedUsing(peerId: String, endpoint: String, transport: String?) {
        val coordinatorAlive = isCoordinatorAlive()
        val primaryDead = endpoint == "-" &&
            peerId == activeVpnConfig?.targetPeerId &&
            !disconnectRequested.get() &&
            coordinatorAlive
        TcpPeerRuntime.update { state ->
            val updatedDevices = state.devices.map { device ->
                if (device.peerId == peerId) device.copy(
                    connectedUsing = endpoint,
                    transport = transport ?: device.transport,
                ) else device
            }
            if (primaryDead && (state.status == ConnectionStatus.TCP6_DIRECT || state.status == ConnectionStatus.TCP4_DIRECT)) {
                state.copy(
                    status = ConnectionStatus.NO_DIRECT_CONNECTION,
                    endpoint = "-",
                    overlayIpv4 = "-",
                    overlayIpv6 = "-",
                    connectedAtMillis = null,
                    detail = "The direct connection was lost. Reconnecting.",
                    devices = updatedDevices,
                )
            } else if (
                peerId == activeVpnConfig?.targetPeerId &&
                endpoint != "-" &&
                !transport.isNullOrBlank() &&
                transport != "-" &&
                state.status == ConnectionStatus.NO_DIRECT_CONNECTION &&
                !disconnectRequested.get()
            ) {
                val recoveredStatus = if (transport.contains("6")) ConnectionStatus.TCP6_DIRECT else ConnectionStatus.TCP4_DIRECT
                val assignment = currentAddressAssignment
                meshReconnectFailures.remove(peerId)
                state.copy(
                    status = recoveredStatus,
                    endpoint = endpoint,
                    overlayIpv4 = assignment?.ipv4?.hostAddress ?: state.overlayIpv4,
                    overlayIpv6 = assignment?.ipv6?.hostAddress ?: state.overlayIpv6,
                    connectedAtMillis = System.currentTimeMillis(),
                    detail = "Direct ${if (recoveredStatus == ConnectionStatus.TCP6_DIRECT) "TCP6" else "TCP4"} peer-to-peer tunnel active.",
                    devices = updatedDevices,
                )
            } else {
                state.copy(devices = updatedDevices)
            }
        }
        if (primaryDead) {
            updateNotification(ConnectionStatus.NO_DIRECT_CONNECTION)
        } else if (
            peerId == activeVpnConfig?.targetPeerId &&
            endpoint != "-" &&
            !transport.isNullOrBlank() &&
            transport != "-" &&
            tunnel == null &&
            !isCoordinatorAlive() &&
            !disconnectRequested.get() &&
            !destroyed
        ) {
            Log.w(TAG, "Primary socket recovered for $peerId while tunnel and coordinator are closed; forcing clean reconnect")
            closeQuietly(coordinatorSocket)
            activePrimaryTunToPeer?.cancel()
        }
    }

    private fun localIpv6ForPrefix(packet: ByteArray): Inet6Address? {
        val candidates = buildList {
            currentAddressAssignment?.ipv6?.let(::add)
            secondaryAddressAssignments.values.forEach { add(it.ipv6) }
        }
        return candidates.firstOrNull { addr ->
            val raw = addr.address
            var match = true
            for (i in 0 until 8) {
                if (raw[i] != packet[24 + i]) {
                    match = false
                    break
                }
            }
            match
        }
    }

    private fun activeIpv4Subnets(): List<Pair<Inet4Address, Int>> = buildList {
        currentAddressAssignment?.let { add(it.ipv4 to it.ipv4PrefixLength) }
        secondaryAddressAssignments.values.forEach { add(it.ipv4 to it.ipv4PrefixLength) }
    }

    private fun localIpv4ForSubnet(packet: ByteArray): Inet4Address? {
        val dst = runCatching { InetAddress.getByAddress(packet.copyOfRange(16, 20)) as? Inet4Address }.getOrNull()
            ?: return null
        return activeIpv4Subnets().firstOrNull { (addr, prefixLen) ->
            networkAddress(dst, prefixLen) == networkAddress(addr, prefixLen)
        }?.first
    }

    private fun processInboundPacket(
        packet: ByteArray,
        peerId: String,
        overlayIpv6: Inet6Address,
        output: java.io.OutputStream,
        tunPackets: TunPacketSink,
        length: Int = packet.size,
    ): Int {
        if (com.tcppeer.android.protocol.isAllPeersPacket(packet, length, activeIpv4Subnets())) {
            if (multicastDeduper.seenOrAdd(packet, length)) return 0
            if ((packet[0].toInt() ushr 4) == 4) {
                localIpv4ForSubnet(packet)?.let { localIp4 ->
                    val localPacket = com.tcppeer.android.protocol.rewriteIpv4Destination(packet, localIp4, length)
                    if (!tunPackets.offer(localPacket, localPacket.size)) {
                        Log.w(TAG, "TUN receive queue full; dropping all-peers IPv4 packet from peer_id=$peerId")
                    }
                }
            } else {
                localIpv6ForPrefix(packet)?.let { localIp6 ->
                    val localPacket = com.tcppeer.android.protocol.rewriteIpv6Destination(packet, localIp6, length)
                    if (!tunPackets.offer(localPacket, localPacket.size)) {
                        Log.w(TAG, "TUN receive queue full; dropping all-peers IPv6 packet from peer_id=$peerId")
                    }
                }
            }
            return 0
        }
        if (isHostIsolated(packet, length, overlayIpv6)) return 0
        if (!tunPackets.offer(packet, length))
            Log.w(TAG, "TUN receive queue full; dropping packet from peer_id=$peerId")
        return 0
    }

    private fun isHostIsolated(packet: ByteArray, length: Int, overlayIpv6: Inet6Address): Boolean {
        if (length < 20) return false
        val version = packet[0].toInt().ushr(4)
        val (srcBytes, dstBytes) = when (version) {
            4 -> {
                if (length < 20) return false
                packet.copyOfRange(12, 16) to packet.copyOfRange(16, 20)
            }
            6 -> {
                if (length < 40) return false
                packet.copyOfRange(8, 24) to packet.copyOfRange(24, 40)
            }
            else -> return false
        }

        val lanAddrs = physicalLanAddresses
        val lanPrefixes = physicalLanPrefixes
        if (lanAddrs.isEmpty() && lanPrefixes.isEmpty()) return false

        for (addr in lanAddrs) {
            if (addr.contentEquals(dstBytes)) return true
        }

        for (prefix in lanPrefixes) {
            if (contains(prefix, dstBytes)) return true
        }

        if (dstBytes.contentEquals(overlayIpv6.address)) {
            for (addr in lanAddrs) {
                if (addr.contentEquals(srcBytes)) return true
            }
            for (prefix in lanPrefixes) {
                if (contains(prefix, srcBytes)) return true
            }
        }

        return false
    }

    private fun isOutboundLanBlocked(packet: ByteArray, length: Int): Boolean {
        if (length < 20) return false
        val version = packet[0].toInt().ushr(4)
        val dstBytes = when (version) {
            4 -> if (length >= 20) packet.copyOfRange(16, 20) else return false
            6 -> if (length >= 40) packet.copyOfRange(24, 40) else return false
            else -> return false
        }
        for (addr in physicalLanAddresses) {
            if (addr.contentEquals(dstBytes)) return true
        }
        for (prefix in physicalLanPrefixes) {
            if (contains(prefix, dstBytes)) return true
        }
        return false
    }

    private fun handleTppControl(
        peerId: String,
        command: String,
        identifier: Long,
    ) {
        // readData()/readDataInto() already write exactly one TPP-PONG while
        // consuming TPP-PING.  Queuing a second reply here leaked one blocked
        // Dispatchers.IO worker per probe whenever the socket writer stalled;
        // enough stalled peers could eventually starve unrelated control and
        // DATA workers while every TCP socket still looked ESTABLISHED.
        if (command == "TPP-PING") return
        if (command != "TPP-PONG") return
        pendingTppPings.remove(identifier)?.let { (pingPeerId, sentAt) ->
            val latencyMillis = (System.nanoTime() - sentAt) / 1_000_000.0
            TcpPeerRuntime.recordPing(pingPeerId, latencyMillis)
            Log.d(TAG, "TPCP TPP reply received peer_id=$peerId identifier=$identifier")
        }
    }

    private fun recordCoordPong(message: ControlMessage) {
        val t1 = message.field("T1")?.toLongOrNull() ?: return
        val t2 = message.field("T2")?.toLongOrNull() ?: return
        val t3 = message.field("T3")?.toLongOrNull() ?: return
        val t4 = System.currentTimeMillis()
        val rttMs = (t4 - t1) - (t3 - t2)
        if (rttMs !in 0L..5_000L) return
        val offsetMs = ((t2 - t1) + (t3 - t4)) / 2L
        synchronized(coordClockSamples) {
            if (coordClockSamples.size >= 8) coordClockSamples.removeFirst()
            coordClockSamples.addLast(rttMs to offsetMs)
            coordClockOffsetMs = coordClockSamples.minByOrNull { it.first }?.second
        }
    }

    private fun computePunchDelayMs(punch: ControlMessage): Long {
        val startAfterMillis = punch.field("Start-After-Ms")?.toLongOrNull() ?: 400L
        val startMillis = punch.field("Start-Ms")?.toLongOrNull() ?: return startAfterMillis
        val offsetMs = coordClockOffsetMs
        if (offsetMs == null) {
            Log.i(TAG, "Punch delay fallback startAfter=${startAfterMillis}ms (no clock offset)")
            return startAfterMillis
        }
        val targetLocalMs = startMillis - offsetMs
        val delayMs = (targetLocalMs - System.currentTimeMillis()).coerceIn(0L, 2_500L)
        Log.i(TAG, "Punch delay synced=${delayMs}ms offset=${offsetMs}ms startAfter=${startAfterMillis}ms")
        return delayMs
    }

    private fun awaitPunchGo(input: java.io.InputStream, output: java.io.OutputStream, targetPeerId: String): ControlMessage {
        while (true) {
            when (val message = TcpPeerProtocol.readControl(input)) {
                is ControlMessage -> when (message.command) {
                    "PUNCH-GO" -> if (message.field("Peer-ID") == targetPeerId) return message
                    "PUNCH-REQUEST" -> {
                        val requestedPeer = message.field("Peer-ID")
                        if (requestedPeer == targetPeerId) {
                            writeCoordinatorControl(output, ControlMessage("PUNCH-READY", mapOf(
                                "Peer-ID" to targetPeerId,
                            )))
                        } else {
                            Log.i(
                                TAG,
                                "Deferring mesh punch for peer_id=$requestedPeer until the primary tunnel is ready",
                            )
                        }
                    }
                    "PING", "KEEPALIVE" -> writeCoordinatorControl(output, ControlMessage("PONG"))
                    "PONG" -> recordCoordPong(message)
                    "START-COORDINATOR-PROBE-SOCK" -> {
                        val probeFamily = message.field("Family")?.trim()?.uppercase().orEmpty().ifEmpty { "IPv4" }
                        val probePort = message.field("Port")?.toIntOrNull()?.takeIf { it in 1..65535 }
                            ?: (activeVpnConfig?.directPort ?: 7444)
                        startCoordinatorProbeSocket(probeFamily, probePort)
                    }
                    "CLOSE-COORDINATOR-PROBE-SOCK" -> {
                        val probeFamily = message.field("Family")?.trim()?.uppercase().orEmpty().ifEmpty { "IPv4" }
                        val probePort = message.field("Port")?.toIntOrNull()?.takeIf { it in 1..65535 } ?: 0
                        closeCoordinatorProbeSocket(probeFamily, probePort)
                    }
                    "AUTH-ERROR", "DISCONNECT" -> throw ProtocolException(message.field("Reason") ?: "Coordinator disconnected")
                    "ERROR" -> throw ProtocolException(message.field("Reason") ?: "Coordinator rejected the direct connection")
                }
            }
        }
    }

    private fun readExpectedControl(
        input: java.io.InputStream,
        output: java.io.OutputStream,
        expectedCommand: String,
        phase: String,
    ): ControlMessage {
        while (true) {
            val message = TcpPeerProtocol.readControl(input)
            when (message.command) {
                expectedCommand -> return message
                "PING", "KEEPALIVE" -> {
                    Log.d(TAG, "Answered coordinator liveness probe while waiting for $phase")
                    writeCoordinatorControl(output, ControlMessage("PONG"))
                }
                "START-COORDINATOR-PROBE-SOCK" -> {
                    val probeFamily = message.field("Family")?.trim()?.uppercase().orEmpty().ifEmpty { "IPv4" }
                    val probePort = message.field("Port")?.toIntOrNull()?.takeIf { it in 1..65535 }
                        ?: (activeVpnConfig?.directPort ?: 7444)
                    startCoordinatorProbeSocket(probeFamily, probePort)
                }
                "CLOSE-COORDINATOR-PROBE-SOCK" -> {
                    val probeFamily = message.field("Family")?.trim()?.uppercase().orEmpty().ifEmpty { "IPv4" }
                    val probePort = message.field("Port")?.toIntOrNull()?.takeIf { it in 1..65535 } ?: 0
                    closeCoordinatorProbeSocket(probeFamily, probePort)
                }
                "AUTH-ERROR", "DISCONNECT", "ERROR" -> throw ProtocolException(
                    message.field("Reason") ?: "Coordinator rejected $phase",
                )
                "PEER-INFO", "PUNCH-REQUEST", "PUNCH-GO", "PUNCH-FAILED", "PUNCH-SUCCESS", "CONNECTION-DIED!!", "PEER-DISCONNECTED" -> {
                    // Directory and punch notifications are asynchronous and
                    // may be queued immediately before a retrying REGISTER.
                    // The primary/mesh loops request fresh state after this
                    // synchronous phase, so a stale notification must not
                    // tear down the newly established control session.
                    Log.i(
                        TAG,
                        "Deferred asynchronous coordinator message command=${message.command} " +
                            "while waiting for $expectedCommand during $phase",
                    )
                }
                else -> throw ProtocolException(
                    "Coordinator sent ${message.command} while waiting for $expectedCommand during $phase",
                )
            }
        }
    }

    private fun readDeviceList(input: java.io.InputStream) {
        val devices = LinkedHashMap<String, NetworkDevice>()
        var expectedCount = -1
        var receivedCount = 0
        while (true) {
            val message = TcpPeerProtocol.readControl(input)
            if (message.command == "PONG") {
                recordCoordPong(message)
                continue
            }
            if (message.command == "START-COORDINATOR-PROBE-SOCK") {
                val probeFamily = message.field("Family")?.trim()?.uppercase().orEmpty().ifEmpty { "IPv4" }
                val probePort = message.field("Port")?.toIntOrNull()?.takeIf { it in 1..65535 }
                    ?: (activeVpnConfig?.directPort ?: 7444)
                startCoordinatorProbeSocket(probeFamily, probePort)
                continue
            }
            if (message.command == "CLOSE-COORDINATOR-PROBE-SOCK") {
                val probeFamily = message.field("Family")?.trim()?.uppercase().orEmpty().ifEmpty { "IPv4" }
                val probePort = message.field("Port")?.toIntOrNull()?.takeIf { it in 1..65535 } ?: 0
                closeCoordinatorProbeSocket(probeFamily, probePort)
                continue
            }
            if (message.command == "ERROR") throw ProtocolException(message.field("Reason") ?: "Device list failed")
            if (message.command != "PEER-INFO") continue
            when (message.field("Action")) {
                "List" -> {
                    val peerIds = message.fields.keys
                        .filter { it.startsWith("Peer-") && it.endsWith("-Device-Name") }
                        .map { it.removePrefix("Peer-").removeSuffix("-Device-Name") }
                    for (devicePeerId in peerIds) {
                        val prefix = "Peer-$devicePeerId-"
                        val coordinatorOnline = message.field("${prefix}Online") == "yes"
                        val activeSocket = synchronized(meshAdoptionLock) {
                            meshSockets[devicePeerId]?.takeUnless { it.isClosed }
                        }
                        val activeEndpoint = if (activeSocket != null) {
                            meshEndpoints[devicePeerId] ?: formatSocketEndpoint(activeSocket)
                        } else {
                            "-"
                        }
                        val devIpv4Port = message.field("${prefix}IPv4-Port")?.toIntOrNull()
                            ?: message.field("${prefix}Mapped-IPv4-Port")?.toIntOrNull()
                        val devIpv6Port = message.field("${prefix}IPv6-Port")?.toIntOrNull()
                            ?: message.field("${prefix}Mapped-IPv6-Port")?.toIntOrNull()
                            ?: message.field("${prefix}Port")?.toIntOrNull()
                        devices[devicePeerId] = NetworkDevice(
                            peerId = devicePeerId,
                            displayName = message.field("${prefix}Device-Name") ?: devicePeerId,
                            online = coordinatorOnline || activeSocket != null,
                            role = message.field("${prefix}Role") ?: "Client",
                            platform = message.field("${prefix}Platform") ?: "Unknown",
                            transport = activeSocket?.let(::socketFamily) ?: "-",
                            ipv4 = message.field("${prefix}IPv4").orEmpty().ifBlank { "-" },
                            ipv6 = message.field("${prefix}IPv6").orEmpty().ifBlank { "-" },
                            overlayIpv4 = message.field("${prefix}Overlay-IPv4").orEmpty().ifBlank { "-" },
                            overlayIpv6 = message.field("${prefix}Overlay-IPv6").orEmpty().ifBlank { "-" },
                            connectedUsing = activeEndpoint,
                            port = message.field("${prefix}Port")?.toIntOrNull() ?: 7444,
                            ipv4Port = devIpv4Port,
                            ipv6Port = devIpv6Port,
                        )
                    }
                    TcpPeerRuntime.update { state -> state.copy(devices = devices.values.sortedWith(
                        compareByDescending<NetworkDevice> { it.online }.thenBy { it.displayName.lowercase() },
                    )) }
                    return
                }
            }
        }
    }

    private fun updateConnecting(detail: String) {
        if (disconnectRequested.get() || destroyed || activeServiceInstance.get() !== this) return
        TcpPeerRuntime.update { it.copy(status = ConnectionStatus.CONNECTING, detail = detail) }
    }

    private fun isCoordinatorAlive(): Boolean =
        !coordinatorDead.get() && coordinatorSocket?.takeUnless { it.isClosed } != null

    private fun writeCoordinatorControl(
        output: java.io.OutputStream,
        message: ControlMessage,
    ) {
        try {
            synchronized(output) {
                TcpPeerProtocol.writeControl(output, message)
            }
        } catch (error: Exception) {
            coordinatorDead.set(true)
            throw error
        }
    }

    private fun notifyCoordinatorPunchSuccess(peerId: String) {
        activeCoordinatorOutput?.takeIf { coordinatorSocket?.takeUnless { s -> s.isClosed } != null }?.let { output ->
            try {
                writeCoordinatorControl(output, ControlMessage("PUNCH-SUCCESS", mapOf("Peer-ID" to peerId)))
                Log.i(TAG, "Sent PUNCH-SUCCESS for peer_id=$peerId to coordinator")
            } catch (error: Exception) {
                Log.w(TAG, "Failed to send PUNCH-SUCCESS for peer_id=$peerId", error)
            }
        }
    }

    private fun notifyCoordinatorPunchFailed(peerId: String, reason: String = "") {
        activeCoordinatorOutput?.takeIf { coordinatorSocket?.takeUnless { s -> s.isClosed } != null }?.let { output ->
            try {
                val fields = linkedMapOf("Peer-ID" to peerId)
                val cleanReason = reason.replace('\r', ' ').replace('\n', ' ').trim().take(240)
                if (cleanReason.isNotEmpty()) {
                    fields["Reason"] = cleanReason
                }
                writeCoordinatorControl(output, ControlMessage("PUNCH-FAILED", fields))
                Log.i(TAG, "Sent PUNCH-FAILED for peer_id=$peerId reason=${cleanReason.ifEmpty { "none" }} to coordinator")
            } catch (error: Exception) {
                Log.w(TAG, "Failed to send PUNCH-FAILED for peer_id=$peerId", error)
            }
        }
    }

    private fun startCoordinatorProbeSocket(familyName: String, port: Int) {
        val key = "$familyName:$port"
        coordinatorProbeServers.remove(key)?.let { runCatching { it.close() } }
        try {
            val serverSocket = java.net.ServerSocket()
            serverSocket.reuseAddress = true
            val bindAddr = if (familyName == "IPV6") InetAddress.getByName("::") else InetAddress.getByName("0.0.0.0")
            serverSocket.bind(InetSocketAddress(bindAddr, port), 4)
            serverSocket.soTimeout = 10_000
            coordinatorProbeServers[key] = serverSocket
            Log.i(TAG, "Opened coordinator probe listener ($familyName port=$port)")
            serviceScope.launch(Dispatchers.IO) {
                try {
                    while (!serverSocket.isClosed && coordinatorProbeServers[key] === serverSocket) {
                        val client = try {
                            serverSocket.accept()
                        } catch (_: SocketTimeoutException) {
                            break
                        } catch (_: Exception) {
                            break
                        }
                        try {
                            client.soTimeout = 2_000
                            val req = TcpPeerProtocol.readControl(BufferedInputStream(client.getInputStream()))
                            if (req.command == "COORDINATOR-PROBE-TEST") {
                                TcpPeerProtocol.writeControl(client.getOutputStream(), ControlMessage("COORDINATOR-PROBE-OK"))
                                Log.i(TAG, "Answered COORDINATOR-PROBE-TEST with COORDINATOR-PROBE-OK ($familyName port=$port)")
                            }
                        } catch (_: Exception) {
                        } finally {
                            closeQuietly(client)
                        }
                    }
                } finally {
                    coordinatorProbeServers.remove(key, serverSocket)
                    runCatching { serverSocket.close() }
                }
            }
        } catch (error: Exception) {
            Log.w(TAG, "Failed to open coordinator probe listener ($familyName port=$port): ${error.message}")
        }
    }

    private fun closeCoordinatorProbeSocket(familyName: String, port: Int) {
        val keys = if (port in 1..65535) {
            listOf("$familyName:$port")
        } else {
            coordinatorProbeServers.keys.filter { it.startsWith("$familyName:") }
        }
        keys.forEach { key ->
            coordinatorProbeServers.remove(key)?.let { serverSocket ->
                runCatching { serverSocket.close() }
                Log.i(TAG, "Closed coordinator probe listener ($key)")
            }
        }
    }

    private fun notifyCoordinatorConnectionDied(peerId: String, reason: String = "") {
        activeCoordinatorOutput?.takeIf { coordinatorSocket?.takeUnless { s -> s.isClosed } != null }?.let { output ->
            try {
                val fields = linkedMapOf("Peer-ID" to peerId)
                val cleanReason = reason.replace('\r', ' ').replace('\n', ' ').trim().take(240)
                if (cleanReason.isNotEmpty()) {
                    fields["Reason"] = cleanReason
                }
                writeCoordinatorControl(output, ControlMessage("CONNECTION-DIED!!", fields))
                Log.i(TAG, "Sent CONNECTION-DIED!! for peer_id=$peerId reason=${cleanReason.ifEmpty { "none" }} to coordinator")
            } catch (error: Exception) {
                Log.w(TAG, "Failed to send CONNECTION-DIED!! for peer_id=$peerId", error)
            }
        }
    }

    private fun recoverDeadMeshPeer(
        peerId: String,
        socket: Socket,
        family: DirectFamily,
        fallbackPort: Int,
        dropReason: String,
    ) {
        val rstAddr = socket.inetAddress?.hostAddress?.substringBefore('%').orEmpty()
        val rstPort = socket.port
        if (rstAddr.isNotEmpty() && rstPort in 1..65535) {
            lastRstEndpoints[peerId] = rstAddr to rstPort
        }
        rotateDirectPort(family, activeDirectPorts[family] ?: fallbackPort, dropReason)
        notifyCoordinatorConnectionDied(peerId, dropReason)
        meshReadySentAt.remove(peerId)
        if (shouldRequestMeshPunch(peerId)) {
            activeCoordinatorOutput?.takeIf { coordinatorSocket?.takeUnless { s -> s.isClosed } != null }?.let { output ->
                try {
                    writeCoordinatorControl(
                        output,
                        ControlMessage("PUNCH-READY", mapOf("Peer-ID" to peerId)),
                    )
                    Log.i(TAG, "Sent PUNCH-READY to recover mesh peer_id=$peerId reason=$dropReason")
                } catch (error: Exception) {
                    Log.w(TAG, "Failed to send PUNCH-READY for dead mesh peer_id=$peerId", error)
                }
            }
        }
    }

    private fun resolveCoordinatorAddresses(
        config: VpnConfiguration,
        physicalNetwork: Network?,
    ): List<InetAddress> {
        if (config.useCoordinatorIps) {
            val result = mutableListOf<InetAddress>()
            val ipv4 = config.coordinatorIpv4.trim()
            val ipv6 = config.coordinatorIpv6.trim().removeSurrounding("[", "]")
            if (ipv4.isNotEmpty()) {
                result += InetAddress.getByName(ipv4)
            }
            if (ipv6.isNotEmpty()) {
                result += InetAddress.getByName(ipv6)
            }
            require(result.isNotEmpty()) { "At least one Coordinator IPv4 or IPv6 address is required" }
            return result
        }
        val normalized = config.coordinatorAddress.trim().removeSurrounding("[", "]")
        require(normalized.isNotEmpty()) { "Coordinator DNS name is required" }
        return try {
            physicalNetwork?.getAllByName(normalized)?.toList()
                ?: TransportPolicy.resolveTcpAddresses(normalized)
        } catch (error: java.net.UnknownHostException) {
            throw IllegalArgumentException("Cannot resolve coordinator DNS name: ${config.coordinatorAddress}", error)
        }
    }

    private fun isPortConflictOrUnavailable(error: Throwable?): Boolean {
        var current = error
        while (current != null) {
            val msg = current.message.orEmpty()
            if (msg.contains("EADDRNOTAVAIL", ignoreCase = true) ||
                msg.contains("EADDRINUSE", ignoreCase = true) ||
                msg.contains("Cannot assign requested address", ignoreCase = true) ||
                msg.contains("Address already in use", ignoreCase = true)) {
                return true
            }
            if (current is android.system.ErrnoException) {
                if (current.errno == OsConstants.EADDRNOTAVAIL ||
                    current.errno == OsConstants.EADDRINUSE) {
                    return true
                }
            }
            current = current.cause
        }
        return false
    }

    private fun openCoordinator(
        config: VpnConfiguration,
        preferIpv6: Boolean,
        physicalNetwork: Network?,
        preferredBindIpv6: Inet6Address? = null,
        bindPort: Int = config.directPort,
    ): Socket {
        val resolved = resolveCoordinatorAddresses(
            config, physicalNetwork,
        )
        val ipv6Addresses = resolved.filterIsInstance<Inet6Address>()
        coordinatorHasIpv6 = ipv6Addresses.isNotEmpty()
        // Enforce TCPeer's no-IPv4-fallback policy: when local IPv6 and
        // coordinator IPv6 are both available, never fall back to IPv4.
        val addresses = if (preferIpv6 && ipv6Addresses.isNotEmpty()) {
            ipv6Addresses
        } else {
            resolved.sortedBy {
                if (preferIpv6) if (it is Inet6Address) 0 else 1 else if (it is Inet4Address) 0 else 1
            }
        }
        var lastError: Exception? = null
        val maxAttempts = 12
        addresses.forEach { address ->
            val family = if (address is Inet6Address) DirectFamily.IPV6 else DirectFamily.IPV4
            val wildcard = if (address is Inet6Address) {
                preferredBindIpv6 ?: InetAddress.getByName("::")
            } else {
                InetAddress.getByName("0.0.0.0")
            }
            for (attempt in 1..maxAttempts) {
                val socket = OsTcpSocket(if (family == DirectFamily.IPV6) OsConstants.AF_INET6 else OsConstants.AF_INET)
                inFlightSockets.add(socket)
                try {
                    socket.reuseAddress = true
                    // Match the Linux transport: the long-lived coordinator socket
                    // owns the NAT mapping for its address family. SO_REUSEADDR lets
                    // listener and simultaneous-open sockets share :7444 while their
                    // remote tuples remain distinct.
                    socket.bindNetwork(physicalNetwork)
                    socket.bind(InetSocketAddress(wildcard, bindPort))
                    requireProtectedOrBound(socket, physicalNetwork, "coordinator")
                    socket.connect(InetSocketAddress(address, config.coordinatorPort), 10_000)
                    socket.tcpNoDelay = false
                    socket.soTimeout = COORDINATOR_TIMEOUT_MS
                    return socket
                } catch (error: Exception) {
                    lastError = error
                    inFlightSockets.remove(socket)
                    socket.close()
                    if (isPortConflictOrUnavailable(error) && attempt < maxAttempts) {
                        try {
                            Thread.sleep(250)
                        } catch (_: InterruptedException) {
                            break
                        }
                    } else {
                        break
                    }
                }
            }
        }
        throw IllegalStateException("Cannot connect to the coordinator", lastError)
    }

    private fun probeMappingBehavior(
        config: VpnConfiguration,
        family: DirectFamily,
        physicalNetwork: Network?,
        pool: List<Pair<Int, Int>>,
        probePort: Int,
    ): String {
        if (pool.isEmpty() || probePort !in 1..65535 || probePort == config.coordinatorPort) {
            return EdmPredictor.classifyMapping(pool)
        }
        val (localPort, firstPublic) = pool.first()
        val label = if (family == DirectFamily.IPV6) "IPv6" else "IPv4"
        return try {
            val target = resolveCoordinatorAddresses(config, physicalNetwork).firstOrNull {
                (family == DirectFamily.IPV6 && it is Inet6Address) ||
                    (family == DirectFamily.IPV4 && it is Inet4Address)
            } ?: return EdmPredictor.classifyMapping(pool)
            val socket = OsTcpSocket(if (family == DirectFamily.IPV6) OsConstants.AF_INET6 else OsConstants.AF_INET)
            try {
                socket.reuseAddress = true
                socket.bindNetwork(physicalNetwork)
                val bindAddr = if (family == DirectFamily.IPV6) {
                    activeLocalIpv6?.let { runCatching { InetAddress.getByName(it) as? Inet6Address }.getOrNull() }
                        ?: InetAddress.getByName("::")
                } else {
                    InetAddress.getByName("0.0.0.0")
                }
                socket.bind(InetSocketAddress(bindAddr, localPort))
                requireProtectedOrBound(socket, physicalNetwork, "eim/edm probe")
                socket.connect(InetSocketAddress(target, probePort), 3_000)
                socket.soTimeout = 3_000
                val (probeIn, probeOut) = negotiatePqStreams(socket, config)
                TcpPeerProtocol.writeControl(probeOut, ControlMessage("ENDPOINT-QUERY"))
                val reply = TcpPeerProtocol.readControl(probeIn)
                val secondPublic = if (reply.command == "ENDPOINT-INFO") {
                    reply.field("Port")?.toIntOrNull()?.takeIf { it in 1..65535 }
                } else {
                    null
                }
                if (secondPublic == null) {
                    EdmPredictor.classifyMapping(pool)
                } else {
                    val result = EdmPredictor.classifyEndpointMapping(listOf(firstPublic, secondPublic), pool)
                    Log.i(
                        TAG,
                        "EIM/EDM probe ($label): local_port=$localPort -> coord:${config.coordinatorPort}=$firstPublic, coord:$probePort=$secondPublic => $result",
                    )
                    result
                }
            } finally {
                closeQuietly(socket)
            }
        } catch (error: Exception) {
            Log.w(TAG, "EIM/EDM probe ($label) against coord:$probePort failed (${error.message}); falling back to pool")
            EdmPredictor.classifyMapping(pool)
        }
    }

    private fun queryPublicEndpoint(
        config: VpnConfiguration,
        family: DirectFamily,
        physicalNetwork: Network?,
        ephemeral: Boolean = false,
        bindPort: Int? = null,
        maxAttempts: Int = 12,
    ): PublicEndpoint? {
        val targetPort = bindPort ?: config.directPort
        if (!ephemeral) {
            endpointMappingSockets.remove(family to targetPort)?.let(::closeQuietly)
        }
        val addresses = resolveCoordinatorAddresses(
            config, physicalNetwork,
        ).filter {
            (family == DirectFamily.IPV6 && it is Inet6Address) ||
                (family == DirectFamily.IPV4 && it is Inet4Address)
        }
        val preferredBindIpv6 = if (family == DirectFamily.IPV6) {
            activeLocalIpv6?.let { runCatching { InetAddress.getByName(it) as? Inet6Address }.getOrNull() }
        } else null
        val wildcard = if (family == DirectFamily.IPV6) {
            preferredBindIpv6 ?: InetAddress.getByName("::")
        } else {
            InetAddress.getByName("0.0.0.0")
        }
        addresses.forEach { address ->
            for (attempt in 1..maxAttempts) {
                val socket = OsTcpSocket(if (family == DirectFamily.IPV6) OsConstants.AF_INET6 else OsConstants.AF_INET)
                var retained = false
                inFlightSockets.add(socket)
                try {
                    socket.reuseAddress = true
                    socket.bindNetwork(physicalNetwork)
                    val localBindPort = if (ephemeral) 0 else targetPort
                    socket.bind(InetSocketAddress(wildcard, localBindPort))
                    requireProtectedOrBound(socket, physicalNetwork, "endpoint query")
                    val connectStartMs = android.os.SystemClock.elapsedRealtime()
                    socket.connect(InetSocketAddress(address, config.coordinatorPort), 5_000)
                    if (family == DirectFamily.IPV4) {
                        ipv4ConnectMs = (android.os.SystemClock.elapsedRealtime() - connectStartMs).coerceAtLeast(1L)
                    }
                    if (ephemeral) {
                        activeDirectPorts[family] = socket.localPort
                    }
                    socket.soTimeout = 5_000
                    val (encIn, encOut) = negotiatePqStreams(socket, config)
                    TcpPeerProtocol.writeControl(encOut, ControlMessage("ENDPOINT-QUERY"))
                    val response = TcpPeerProtocol.readControl(encIn)
                    if (response.command == "ENDPOINT-INFO") {
                        val endpointAddress = response.field("Address")
                        val endpointPort = response.field("Port")?.toIntOrNull()
                        if (!endpointAddress.isNullOrBlank() && endpointPort != null) {
                            socket.soTimeout = 0
                            inFlightSockets.remove(socket)
                            endpointMappingStreams[socket] = encIn to encOut
                            endpointMappingSockets[family to socket.localPort] = socket
                            retained = true
                            Log.i(
                                TAG,
                                "Keeping ${familyLabel(family)} endpoint mapping alive " +
                                    "socket=${socketToken(socket)} local=${socket.localSocketAddress} " +
                                    "public=${formatEndpoint(InetAddress.getByName(endpointAddress), endpointPort)}",
                            )
                            return PublicEndpoint(normalizeEndpointAddress(endpointAddress), endpointPort)
                        }
                    }
                } catch (error: Exception) {
                    if (isPortConflictOrUnavailable(error) && attempt < maxAttempts) {
                        try {
                            Thread.sleep(250)
                        } catch (_: InterruptedException) {
                            break
                        }
                        continue
                    }
                    Log.w(
                        TAG,
                        "${familyLabel(family)} endpoint discovery failed " +
                            "network=$physicalNetwork coordinator=${address.hostAddress}",
                        error,
                    )
                    break
                } finally {
                    inFlightSockets.remove(socket)
                    if (!retained) socket.close()
                }
            }
        }
        return null
    }

    private fun negotiatePqStreams(
        socket: Socket,
        config: VpnConfiguration,
    ): Pair<java.io.InputStream, java.io.OutputStream> {
        val rawIn = socket.getInputStream()
        val rawOut = socket.getOutputStream()
        val kemKeyPair = PqCrypto.keygen()
        writeCoordinatorControl(rawOut, ControlMessage("KEM-HELLO", linkedMapOf(
            "KEM-Alg" to PqCrypto.KEM_ALG,
            "KEM-Pub" to PqCrypto.encodeB64(kemKeyPair.pk),
            "Cipher" to PqCrypto.CIPHER_ALG,
            "Network" to config.network,
            "Peer-ID" to config.peerId,
        )))
        val kemReply = TcpPeerProtocol.readControl(rawIn)
        if (kemReply.command != "KEM-REPLY") {
            closeQuietly(socket)
            throw ProtocolException(kemReply.field("Reason") ?: "Coordinator rejected KEM-HELLO")
        }
        val kemCt = PqCrypto.decodeB64(kemReply.field("KEM-CT").orEmpty())
        val sharedSecret = PqCrypto.decap(kemCt, kemKeyPair.sk)
        val sessionKeys = PqCrypto.deriveSessionKeys(sharedSecret, config.secret, kemKeyPair.pk, kemCt)
        val cipher = AesGcmCipher(sendKey = sessionKeys.c2s, recvKey = sessionKeys.s2c)
        return EncryptedInputStream(rawIn, cipher) to EncryptedOutputStream(rawOut, cipher)
    }

    private fun closeEndpointMappingSockets() {
        endpointMappingSockets.values.forEach {
            endpointMappingStreams.remove(it)
            closeQuietly(it)
        }
        endpointMappingSockets.clear()
        endpointMappingStreams.clear()
    }

    private suspend fun openDirect(
        address: InetAddress,
        port: Int,
        localPort: Int,
        family: DirectFamily,
        bindToUnderlying: Boolean,
    ): Socket =
        withContext(Dispatchers.IO) {
            directPunchMutex.withLock {
                // Both peers must emit their SYN from :7444 at the coordinator's
                // shared start time. A primary listener here races with the active
                // socket: the remote SYN can enter its accept queue immediately
                // before the listener is closed, which resets the winning stream
                // before PEER-INFO. Primary setup is therefore active-active only;
                // the passive listener is prepared later for established mesh.
                closeDirectListener(family)
                openActiveDirect(address, port, localPort, family, "primary", bindToUnderlying)
            }
        }

    private suspend fun raceDirectWithEdmGuesses(
        address: InetAddress,
        exactPort: Int,
        portGuesses: List<Int>,
        localPort: Int,
        family: DirectFamily,
        peerId: String,
        bindToUnderlying: Boolean,
        windowMs: Long = 4_000L,
    ): Pair<Int, Socket> = coroutineScope {
        val candidates = listOf(exactPort) + portGuesses.filter { it != exactPort }
        Log.i(
            TAG,
            "EDM concurrent race peer_id=$peerId family=${familyLabel(family)} " +
                "local_port=$localPort exact=$exactPort guesses=${candidates.size - 1} window_ms=$windowMs",
        )
        closeDirectListener(family)
        val deadlineMs = android.os.SystemClock.elapsedRealtime() + windowMs
        val winner = CompletableDeferred<Pair<Int, Socket>>()
        val remaining = java.util.concurrent.atomic.AtomicInteger(candidates.size)
        val openSockets = Collections.newSetFromMap(ConcurrentHashMap<Socket, Boolean>())

        val boundNetwork = if (bindToUnderlying) {
            synchronized(this@TcpPeerVpnService) { underlyingNetwork }
                ?: throw IllegalStateException("No physical network is available for the direct socket")
        } else {
            null
        }
        val bindAddr = if (family == DirectFamily.IPV6) {
            InetAddress.getByName("::")
        } else {
            InetAddress.getByName("0.0.0.0")
        }

        val jobs = candidates.map { targetPort ->
            launch(Dispatchers.IO) {
                try {
                    while (!winner.isCompleted && !disconnectRequested.get() && !destroyed) {
                        val leftMs = deadlineMs - android.os.SystemClock.elapsedRealtime()
                        if (leftMs <= 50L) return@launch
                        val socket = OsTcpSocket(if (family == DirectFamily.IPV6) OsConstants.AF_INET6 else OsConstants.AF_INET)
                        openSockets.add(socket)
                        try {
                            socket.reuseAddress = true
                            socket.tcpNoDelay = false
                            socket.bindNetwork(boundNetwork)
                            socket.bind(InetSocketAddress(bindAddr, localPort))
                            socket.connect(InetSocketAddress(address, targetPort), leftMs.toInt())
                            socket.soTimeout = 5_000
                            socket.keepAlive = true
                            if (winner.complete(targetPort to socket)) {
                                openSockets.remove(socket)
                                return@launch
                            } else {
                                openSockets.remove(socket)
                                closeQuietly(socket)
                                return@launch
                            }
                        } catch (error: Exception) {
                            openSockets.remove(socket)
                            closeQuietly(socket)
                            val isRefused = error is java.net.ConnectException ||
                                error.message?.contains("ECONNREFUSED", ignoreCase = true) == true
                            val isPortBusy = isPortConflictOrUnavailable(error)
                            if (isPortBusy) {
                                closeDirectListener(family)
                            }
                            if ((isRefused || isPortBusy) && (deadlineMs - android.os.SystemClock.elapsedRealtime()) > 250L && !winner.isCompleted) {
                                delay(if (isPortBusy) 100L else 200L)
                                continue
                            }
                            return@launch
                        }
                    }
                } finally {
                    if (remaining.decrementAndGet() == 0 && !winner.isCompleted) {
                        winner.completeExceptionally(
                            IllegalStateException("exact port and all EDM predicted ports failed"),
                        )
                    }
                }
            }
        }

        try {
            val result = withTimeout(windowMs + 500L) { winner.await() }
            result
        } catch (error: kotlinx.coroutines.TimeoutCancellationException) {
            throw IllegalStateException("exact port and all EDM predicted ports failed", error)
        } finally {
            jobs.forEach { it.cancel() }
            openSockets.toList().forEach(::closeQuietly)
            openSockets.clear()
        }
    }

    private suspend fun openActiveDirect(
        address: InetAddress,
        port: Int,
        localPort: Int,
        family: DirectFamily,
        peerId: String,
        bindToUnderlying: Boolean,
    ): Socket {
        val deadline = android.os.SystemClock.elapsedRealtime() + 12_000L
        var attempt = 0
        var firstRefusedAtMs: Long? = null
        var lastError: Exception? = null
        while (android.os.SystemClock.elapsedRealtime() < deadline) {
            currentCoroutineContext().ensureActive()
            attempt += 1
            val socket = OsTcpSocket(if (family == DirectFamily.IPV6) OsConstants.AF_INET6 else OsConstants.AF_INET)
            inFlightSockets.add(socket)
            try {
            socket.reuseAddress = true
            val boundNetwork = if (bindToUnderlying) {
                synchronized(this@TcpPeerVpnService) { underlyingNetwork }
                    ?: throw IllegalStateException("No physical network is available for the direct socket")
            } else {
                null
            }
            val wildcard = if (family == DirectFamily.IPV6) InetAddress.getByName("::") else InetAddress.getByName("0.0.0.0")
            // TCP simultaneous-open requires the same local endpoint that was
            // used for public mapping discovery. An ephemeral source port makes
            // two-NAT hole punching impossible.
            socket.bindNetwork(boundNetwork)
            try {
                socket.bind(InetSocketAddress(wildcard, localPort))
            } catch (e: Exception) {
                if (isPortConflictOrUnavailable(e)) {
                    Log.w(TAG, "Port $localPort busy on active bind, closing listener for fallback: ${e.message}")
                    closeDirectListener(family)
                    socket.bind(InetSocketAddress(wildcard, localPort))
                } else {
                    throw e
                }
            }
            Log.i(
                TAG,
                "Direct bind succeeded peer_id=$peerId family=${familyLabel(family)} " +
                    "socket=${socketToken(socket)} initiated=true local=${socket.localSocketAddress} " +
                    "remote=${formatEndpoint(address, port)}",
            )
            requireProtectedOrBound(socket, boundNetwork, "direct")
            socket.sendBufferSize = DIRECT_SOCKET_BUFFER_BYTES
            socket.receiveBufferSize = DIRECT_SOCKET_BUFFER_BYTES
            val remaining = (deadline - android.os.SystemClock.elapsedRealtime()).coerceAtLeast(1L)
            // Keep the same four-tuple alive long enough for the peer's SYN to
            // cross this socket. Replacing it every second made simultaneous
            // open intermittent when control delivery or scheduling differed.
            socket.connect(InetSocketAddress(address, port), minOf(8_000L, remaining).toInt())
            socket.tcpNoDelay = false
            socket.soTimeout = 15_000
            inFlightSockets.remove(socket)
            Log.i(
                TAG,
                "Direct connect succeeded peer_id=$peerId family=${familyLabel(family)} " +
                    "attempt=$attempt socket=${socketToken(socket)} initiated=true local=${socket.localSocketAddress} " +
                    "remote=${socket.remoteSocketAddress}",
            )
            return socket
        } catch (error: CancellationException) {
            inFlightSockets.remove(socket)
            socket.close()
            throw error
        } catch (error: Exception) {
                lastError = error
                Log.w(
                    TAG,
                    "Direct connect failed peer_id=$peerId family=${familyLabel(family)} " +
                        "attempt=$attempt socket=${socketToken(socket)} initiated=true local=${socket.localSocketAddress} " +
                        "remote=${formatEndpoint(address, port)} reason=${error.message}",
                )
                inFlightSockets.remove(socket)
                socket.close()
                if (error is ConnectException) {
                    val nowMs = android.os.SystemClock.elapsedRealtime()
                    val refusedSince = firstRefusedAtMs ?: nowMs.also { firstRefusedAtMs = it }
                    if (nowMs - refusedSince >= 2_000L) {
                        break
                    }
                } else {
                    firstRefusedAtMs = null
                }
                if (android.os.SystemClock.elapsedRealtime() < deadline) {
                    // A fixed delay on both peers can phase-lock fast RST/
                    // ECONNREFUSED retries, leaving neither socket in SYN-SENT
                    // when the other SYN arrives. Jitter breaks that cycle.
                    delay(if (error is ConnectException) Random.nextLong(15, 76) else 100)
                }
            }
        }
        val label = if (family == DirectFamily.IPV6) "TCP6" else "TCP4"
        throw IllegalStateException("$label direct connection failed after retry window; no fallback is allowed", lastError)
    }

    private fun requireProtectedOrBound(socket: Socket, network: Network?, purpose: String) {
        if (socket is OsTcpSocket && protectDescriptor(socket.fileDescriptor)) return
        if (socket !is OsTcpSocket && protect(socket)) return
        if (network != null) {
            // During handover from another VpnService, Android can keep the old
            // VPN prepared until this service establishes its tunnel. In that
            // interval protect() returns false even though Network.bindSocket()
            // has already pinned this socket to a concrete physical network.
            // Reject only unbound sockets: a network-bound socket cannot loop
            // back through either the old VPN or the tunnel established later.
            Log.w(TAG, "VPN protect was unavailable for $purpose socket; using explicit network=$network binding")
            return
        }
        throw IllegalStateException("Cannot protect the $purpose socket from the VPN")
    }

    private fun protectDescriptor(descriptor: FileDescriptor): Boolean {
        val duplicate = ParcelFileDescriptor.dup(descriptor)
        return try {
            protect(duplicate.fd)
        } finally {
            duplicate.close()
        }
    }

    private fun acceptPassiveDirect(family: DirectFamily): Socket {
        val listener = synchronized(directListeners) { directListeners[family] }
            ?: throw IllegalStateException("No passive direct listener is available")
        listener.soTimeout = 1_000
        return listener.accept().also {
            val protected = if (it is OsTcpSocket) protectDescriptor(it.fileDescriptor) else protect(it)
            if (!protected) {
                it.close()
                throw IllegalStateException("Cannot protect the accepted direct socket from the VPN")
            }
            it.sendBufferSize = DIRECT_SOCKET_BUFFER_BYTES
            it.receiveBufferSize = DIRECT_SOCKET_BUFFER_BYTES
            it.tcpNoDelay = false
            it.soTimeout = 15_000
            Log.i(
                TAG,
                "Direct accept succeeded peer_id=pending family=${familyLabel(family)} " +
                    "socket=${socketToken(it)} initiated=false local=${it.localSocketAddress} " +
                    "remote=${it.remoteSocketAddress}",
            )
        }
    }

    private fun prepareDirectListener(localPort: Int, family: DirectFamily) {
        synchronized(directListeners) {
            val existing = directListeners[family]
            if (existing != null && !existing.isClosed) {
                val existingPort = (existing.localSocketAddress as? InetSocketAddress)?.port
                if (existingPort == localPort) return
                Log.i(TAG, "Rebinding ${familyLabel(family)} direct listener from :$existingPort to :$localPort")
                runCatching { existing.close() }
                directListeners.remove(family, existing)
            }
            closeCoordinatorProbeSocket(family.name, localPort)
            val listener = OsTcpServerSocket(
                if (family == DirectFamily.IPV6) OsConstants.AF_INET6 else OsConstants.AF_INET,
            )
            try {
                listener.reuseAddress = true
                val wildcard = if (family == DirectFamily.IPV6) "::" else "0.0.0.0"
                listener.bind(InetSocketAddress(InetAddress.getByName(wildcard), localPort), 32)
                directListeners[family] = listener
                Log.i(
                    TAG,
                    "Direct listener ready family=${familyLabel(family)} " +
                        "socket=${socketToken(listener)} local=${listener.localSocketAddress}",
                )
            } catch (error: Exception) {
                Log.e(TAG, "Cannot listen for passive ${family.name} direct connections on port $localPort", error)
                listener.close()
            }
        }
    }

    private fun closeDirectListeners() {
        synchronized(directListeners) {
            directListeners.values.forEach(::closeQuietly)
            directListeners.clear()
        }
    }

    private fun closeDirectListener(family: DirectFamily) {
        synchronized(directListeners) {
            directListeners.remove(family)?.let { listener ->
                Log.i(
                    TAG,
                    "Direct listener closed family=${familyLabel(family)} " +
                        "socket=${socketToken(listener)} local=${listener.localSocketAddress} " +
                        "reason=simultaneous-open",
                )
                closeQuietly(listener)
            }
        }
    }

    @Volatile
    private var currentAddressAssignment: com.tcppeer.android.protocol.PeerAddressAssignment? = null
    @Volatile
    private var coordinatorHasIpv6: Boolean = false
    @Volatile
    private var activeVpnConfig: VpnConfiguration? = null
    @Volatile
    private var activeTunnelGeneration: Long = 0L
    @Volatile
    private var activeTunPacketSink: TunPacketSink? = null
    @Volatile
    private var activeTunInputRef: java.util.concurrent.atomic.AtomicReference<java.io.FileInputStream>? = null
    private val secondaryAddressAssignments =
        ConcurrentHashMap<String, com.tcppeer.android.protocol.PeerAddressAssignment>()
    private val multicastDeduper = com.tcppeer.android.protocol.PdMulticastDeduper()
    @Volatile
    private var activePeerOutputs: Map<String, java.io.OutputStream> = emptyMap()

    private val secondaryPendingV4 =
        ConcurrentHashMap<String, com.tcppeer.android.protocol.Ipv4AddressAssignment>()
    private val secondaryPendingV6 =
        ConcurrentHashMap<String, com.tcppeer.android.protocol.Ipv6AddressAssignment>()

    private fun isSecondaryExitNode(peerId: String): Boolean =
        peerId != activeVpnConfig?.targetPeerId &&
            TcpPeerRuntime.state.value.devices.any { it.peerId == peerId && it.role == "Exit-Node" }

    private fun launchSecondaryExitNodeRefresh(peerId: String, output: java.io.OutputStream): Job? {
        val config = activeVpnConfig ?: return null
        if (!isSecondaryExitNode(peerId)) return null
        return serviceScope.launch(Dispatchers.IO) {
            try {
                val existing = secondaryAddressAssignments[peerId]
                val initial = if (existing != null) {
                    AddressNegotiation.encodeGetAddr(
                        config.peerId,
                        currentIpv4 = "${existing.ipv4.hostAddress}/${existing.ipv4PrefixLength}",
                        currentIpv6 = "${existing.ipv6.hostAddress}/${existing.ipv6PrefixLength}",
                    )
                } else {
                    AddressNegotiation.encodeAddrReq(config.peerId)
                }
                synchronized(output) {
                    output.write(initial)
                    output.flush()
                }
                while (true) {
                    delay(30_000)
                    val cur = secondaryAddressAssignments[peerId]
                    synchronized(output) {
                        output.write(
                            AddressNegotiation.encodeGetAddr(
                                config.peerId,
                                currentIpv4 = cur?.let { "${it.ipv4.hostAddress}/${it.ipv4PrefixLength}" },
                                currentIpv6 = cur?.let { "${it.ipv6.hostAddress}/${it.ipv6PrefixLength}" },
                            ),
                        )
                        output.flush()
                    }
                }
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                Log.d(TAG, "Secondary Exit-Node TPAP refresh ended for $peerId", error)
            }
        }
    }

    private fun handleSecondaryAddrControl(peerId: String, message: ControlMessage) {
        if (!isSecondaryExitNode(peerId) || message.command != "TPAP-REPLY") return
        val existing = secondaryAddressAssignments[peerId]
        val updated = when (message.field("IP-Protocol")?.trim()?.lowercase()) {
            "ipv4" -> {
                val v4 = AddressNegotiation.parseTpapReplyIpv4(message)
                secondaryPendingV4[peerId] = v4
                if (existing != null) {
                    AddressNegotiation.mergeTpapIpv4(existing, v4)
                } else {
                    val v6 = secondaryPendingV6[peerId] ?: return
                    AddressNegotiation.combineTpapAssignments(v4, v6)
                }
            }
            "ipv6" -> {
                val v6 = AddressNegotiation.parseTpapReplyIpv6(message)
                secondaryPendingV6[peerId] = v6
                if (existing != null) {
                    AddressNegotiation.mergeTpapIpv6(existing, v6)
                } else {
                    val v4 = secondaryPendingV4[peerId] ?: return
                    AddressNegotiation.combineTpapAssignments(v4, v6)
                }
            }
            else -> return
        }
        if (existing == updated) return
        val config = activeVpnConfig ?: return
        val primary = currentAddressAssignment ?: return
        val tunSink = activeTunPacketSink ?: return
        val tunInputRef = activeTunInputRef ?: return
        val previous = secondaryAddressAssignments.put(peerId, updated)
        val newDescriptor = establishTunnel(config, primary)
        if (newDescriptor == null) {
            if (previous != null) {
                secondaryAddressAssignments[peerId] = previous
            } else {
                secondaryAddressAssignments.remove(peerId, updated)
            }
            return
        }
        val newStreams = publishTunnel(activeTunnelGeneration, newDescriptor, tunSink)
        tunInputRef.set(newStreams.input)
        Log.i(
            TAG,
            "Configured secondary PeerNet addresses from Exit Node $peerId: " +
                "IPv4=${updated.ipv4.hostAddress}/${updated.ipv4PrefixLength} " +
                "IPv6=${updated.ipv6.hostAddress}/${updated.ipv6PrefixLength}",
        )
    }

    private fun negotiateAddresses(
        input: java.io.InputStream,
        output: java.io.OutputStream,
        config: VpnConfiguration,
    ): com.tcppeer.android.protocol.PeerAddressAssignment {
        output.write(AddressNegotiation.encodeAddrReq(config.peerId))
        output.flush()
        var pendingV4: com.tcppeer.android.protocol.Ipv4AddressAssignment? = null
        var pendingV6: com.tcppeer.android.protocol.Ipv6AddressAssignment? = null
        val deadlineNanos = System.nanoTime() + 15_000_000_000L
        while (System.nanoTime() < deadlineNanos) {
            TcpPeerProtocol.readData(
                input,
                output,
                addrControl = { message ->
                    if (message.command == "TPAP-REPLY") {
                        when (message.field("IP-Protocol")?.trim()?.lowercase()) {
                            "ipv4" -> pendingV4 = AddressNegotiation.parseTpapReplyIpv4(message)
                            "ipv6" -> pendingV6 = AddressNegotiation.parseTpapReplyIpv6(message)
                        }
                    }
                },
                returnOnAddrControl = true,
            )
            val v4 = pendingV4
            val v6 = pendingV6
            if (v4 != null && v6 != null) {
                return AddressNegotiation.combineTpapAssignments(v4, v6)
            }
        }
        throw ProtocolException("Address negotiation timed out waiting for TPAP-REPLY-IPv4 and TPAP-REPLY-IPv6")
    }

    private fun establishTunnel(
        config: VpnConfiguration,
        assignment: com.tcppeer.android.protocol.PeerAddressAssignment,
    ): ParcelFileDescriptor? {
        val (v4Addresses, v6Addresses) = AddressNegotiation.mergeSecondaryAddresses(
            assignment,
            secondaryAddressAssignments.values,
        )
        val builder = Builder()
            .setSession("TCPeer")
            .setMtu(config.mtu)
            .setBlocking(true)
        v4Addresses.forEach { (addr, prefix) -> builder.addAddress(addr, prefix) }
        v6Addresses.forEach { (addr, prefix) -> builder.addAddress(addr, prefix) }
        val effectiveUseExitNode = config.useExitNode && assignment.defaultRoute
        if (config.useExitNode && !assignment.defaultRoute) {
            Log.i(TAG, "Exit Node disabled internet forwarding (Default-Route=no); keeping PeerNet routes only")
        }
        if (!effectiveUseExitNode) {
            val primaryNet4 = networkAddress(assignment.ipv4, assignment.ipv4PrefixLength)
            builder
                .addRoute(primaryNet4, assignment.ipv4PrefixLength)
                .addRoute(assignment.ipv6Prefix, assignment.ipv6PrefixLength)
            secondaryAddressAssignments.values.forEach { sec ->
                val secNet4 = networkAddress(sec.ipv4, sec.ipv4PrefixLength)
                if (secNet4 != primaryNet4) {
                    builder.addRoute(secNet4, sec.ipv4PrefixLength)
                }
                if (sec.ipv6Prefix != assignment.ipv6Prefix) {
                    builder.addRoute(sec.ipv6Prefix, sec.ipv6PrefixLength)
                }
            }
            TcpPeerRuntime.state.value.devices.filter { it.online }.forEach { device ->
                runCatching {
                    val v4 = InetAddress.getByName(device.overlayIpv4) as? Inet4Address
                    if (v4 != null && networkAddress(v4, assignment.ipv4PrefixLength) != primaryNet4) {
                        builder.addRoute(v4, 32)
                    }
                }
                runCatching {
                    val v6 = InetAddress.getByName(device.overlayIpv6.substringBefore('%')) as? Inet6Address
                    if (v6 != null && AddressNegotiation.networkPrefix6(v6, assignment.ipv6PrefixLength) != assignment.ipv6Prefix) {
                        builder.addRoute(v6, 128)
                    }
                }
            }
        }
        preserveLocalNetworkAccess(builder, assignment.ipv4, assignment.ipv6, effectiveUseExitNode)
        excludeAndroidAuto(builder)
        if (!config.blockVpnBypass) {
            builder.allowBypass()
        }
        if (effectiveUseExitNode) {
            assignment.dns.distinctBy { it.hostAddress }.forEach(builder::addDnsServer)
        }
        return builder.establish()
    }

    private fun excludeAndroidAuto(builder: Builder) {
        try {
            builder.addDisallowedApplication(ANDROID_AUTO_PACKAGE)
            Log.i(TAG, "Android Auto excluded from the TCPeer VPN")
        } catch (_: PackageManager.NameNotFoundException) {
            Log.i(TAG, "Android Auto is not installed; no VPN exclusion is needed")
        }
    }

    private fun preserveLocalNetworkAccess(
        builder: Builder,
        tunnelIpv4: InetAddress,
        tunnelIpv6: InetAddress,
        useExitNode: Boolean,
    ) {
        val properties = connectivityManager.activeNetwork?.let(connectivityManager::getLinkProperties)
        val excluded = properties?.linkAddresses.orEmpty()
            .filterNot { it.address.isAnyLocalAddress || it.address.isLoopbackAddress }
            // IpPrefix(InetAddress, int) was added only in API 33. Keep the
            // common representation API-26-safe and construct IpPrefix only
            // inside the guarded Android 13+ branch below.
            .map { RoutePrefix(it.address.address, it.prefixLength) }
            // An overlapping physical prefix cannot be excluded without also
            // bypassing the TCPeer overlay. In that ambiguous case VPN wins.
            .filterNot { contains(it, tunnelIpv4.address) || contains(it, tunnelIpv6.address) }
            .distinctBy { "${InetAddress.getByAddress(it.address).hostAddress}/${it.prefixLength}" }
        if (useExitNode) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                builder.addRoute("0.0.0.0", 0).addRoute("::", 0)
                excluded.forEach {
                    builder.excludeRoute(IpPrefix(InetAddress.getByAddress(it.address), it.prefixLength))
                }
            } else {
                var routes = listOf(
                    RoutePrefix(ByteArray(4), 0),
                    RoutePrefix(ByteArray(16), 0),
                )
                excluded.forEach { prefix ->
                    routes = routes.flatMap { route -> subtractPrefix(route, prefix) }
                }
                routes.forEach { builder.addRoute(InetAddress.getByAddress(it.address), it.prefixLength) }
            }
        }
        if (excluded.isNotEmpty()) {
            Log.i(
                TAG,
                "Keeping directly connected networks outside TCPeer: " + excluded.joinToString {
                    "${InetAddress.getByAddress(it.address).hostAddress}/${it.prefixLength}"
                },
            )
        }
    }


    private fun subtractPrefix(route: RoutePrefix, blocked: RoutePrefix): List<RoutePrefix> {
        if (route.address.size != blocked.address.size || !contains(route, blocked.address)) return listOf(route)
        if (blocked.prefixLength <= route.prefixLength) return emptyList()
        val nextLength = route.prefixLength + 1
        val left = RoutePrefix(route.address.copyOf(), nextLength)
        val rightBytes = route.address.copyOf()
        val byteIndex = route.prefixLength / 8
        val bitMask = 1 shl (7 - route.prefixLength % 8)
        rightBytes[byteIndex] = (rightBytes[byteIndex].toInt() or bitMask).toByte()
        val right = RoutePrefix(rightBytes, nextLength)
        return subtractPrefix(left, blocked) + subtractPrefix(right, blocked)
    }

    private fun contains(prefix: RoutePrefix, address: ByteArray): Boolean {
        if (prefix.address.size != address.size) return false
        val fullBytes = prefix.prefixLength / 8
        for (index in 0 until fullBytes) {
            if (prefix.address[index] != address[index]) return false
        }
        val remaining = prefix.prefixLength % 8
        if (remaining == 0) return true
        val mask = (0xff shl (8 - remaining)) and 0xff
        return (prefix.address[fullBytes].toInt() and mask) == (address[fullBytes].toInt() and mask)
    }

    private suspend fun exchangePackets(
        config: VpnConfiguration,
        generation: Long,
        controlOutput: java.io.OutputStream,
        tunInput: FileInputStream,
        directSocket: Socket,
        directInput: java.io.InputStream,
        directOutput: java.io.OutputStream,
        overlayIpv6: Inet6Address,
        primaryPeerId: String,
        peerOutputs: ConcurrentHashMap<String, java.io.OutputStream>,
        tunPackets: TunPacketSink,
        runPeerToTun: Boolean = true,
        runLiveness: Boolean = true,
        runAddressRefresh: Boolean = true,
    ) = coroutineScope {
        val currentTunInput = java.util.concurrent.atomic.AtomicReference(tunInput)
        activeTunInputRef = currentTunInput
        val lastDataPlaneRx = AtomicLong(System.nanoTime())
        pendingTppPings.clear()
        val pendingTxBytes = AtomicLong(0)
        val pendingRxBytes = AtomicLong(0)
        val outputPending = AtomicBoolean(false)
        val outputFlusher = launch(Dispatchers.IO) {
            try {
                while (true) {
                    delay(DIRECT_FLUSH_INTERVAL_MS)
                    if (outputPending.getAndSet(false)) {
                        synchronized(directOutput) { directOutput.flush() }
                    }
                }
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                Log.w(TAG, "Primary data-plane output flusher failed; closing direct socket", error)
                closeQuietly(directSocket)
            }
        }
        val statistics = launch {
            while (true) {
                delay(250)
                val tx = pendingTxBytes.getAndSet(0)
                val rx = pendingRxBytes.getAndSet(0)
                if (tx != 0L || rx != 0L) {
                    TcpPeerRuntime.update { it.copy(txBytes = it.txBytes + tx, rxBytes = it.rxBytes + rx) }
                }
            }
        }
        /*
         * Simple RAW-IP TX path.
         *
         * Deliberately mirrors the Python implementation:
         *
         *   TUN read -> buffered TCP write -> next TUN read
         *
         * Adjacent packets are coalesced for at most two milliseconds so the
         * kernel can use larger TCP segments/TSO rather than receiving one
         * small write per VPN packet. No per-packet ByteArray copy or TCPeer
         * framing is introduced; IPv4/IPv6 headers still carry boundaries.
         */
        val tunToPeer = launch(Dispatchers.IO) {
            val buffer = ByteArray(65_535)
            var byteBatch = 0L
            var packetBatch = 0
            var activeInput = currentTunInput.get()
            var tunPoll = StructPollfd().apply {
                fd = activeInput.fd
                events = OsConstants.POLLIN.toShort()
            }

            try {
            while (currentCoroutineContext().isActive && !disconnectRequested.get()) {
                val latestInput = currentTunInput.get()
                if (latestInput !== activeInput) {
                    activeInput = latestInput
                    tunPoll = StructPollfd().apply {
                        fd = activeInput.fd
                        events = OsConstants.POLLIN.toShort()
                    }
                }
                tunPoll.revents = 0
                val ready = try {
                    Os.poll(arrayOf(tunPoll), TUN_POLL_MS)
                } catch (err: Exception) {
                    if (currentTunInput.get() !== activeInput) continue
                    throw err
                }
                if (ready == 0) continue
                if (!currentCoroutineContext().isActive) break
                val terminalEvents = OsConstants.POLLERR or OsConstants.POLLHUP or OsConstants.POLLNVAL
                if ((tunPoll.revents.toInt() and terminalEvents) != 0) {
                    if (currentTunInput.get() !== activeInput) continue
                    break
                }
                if ((tunPoll.revents.toInt() and OsConstants.POLLIN) == 0) continue
                val count = try {
                    activeInput.read(buffer)
                } catch (err: Exception) {
                    if (currentTunInput.get() !== activeInput) continue
                    throw err
                }

                if (count < 0) {
                    if (currentTunInput.get() !== activeInput) continue
                    break
                }
                if (count == 0) continue

                val destination = packetDestination(buffer, count)
                if (isOutboundLanBlocked(buffer, count)) {
                    continue
                }
                if (com.tcppeer.android.protocol.isAllPeersPacket(buffer, count, activeIpv4Subnets())) {
                    multicastDeduper.seenOrAdd(buffer, count)
                    peerOutputs.values.distinct().forEach { out ->
                        runCatching {
                            synchronized(out) {
                                TcpPeerProtocol.writeData(out, buffer, 0, count)
                                out.flush()
                            }
                        }
                    }
                    continue
                }
                val directPeer = TcpPeerRuntime.state.value.devices.firstOrNull { device ->
                    device.overlayIpv4 == destination || device.overlayIpv6.substringBefore('%') == destination
                }?.peerId
                val selectedOutput = directPeer?.let(peerOutputs::get)
                if (directPeer != null && selectedOutput == null) {
                    Log.d(TAG, "Dropping packet for $directPeer until its direct connection is ready")
                    continue
                }
                val output = selectedOutput ?: peerOutputs[primaryPeerId] ?: run {
                    continue
                }
                val isPrimaryOutput = output === directOutput
                val flushImmediately = isPrimaryOutput && isTcpControlPacket(buffer, count)
                try {
                    synchronized(output) {
                        // Raw IP uses the packet's own IPv4/IPv6 length as its
                        // boundary in the TCP byte stream.  A TUN read may carry
                        // trailing kernel/offload bytes, so sending `count`
                        // directly can desynchronise every subsequent packet and
                        // leave the receiver blocked while TCP stays ESTABLISHED.
                        TcpPeerProtocol.writeData(output, buffer, 0, count)
                        if (flushImmediately) {
                            output.flush()
                        }
                    }
                } catch (error: Exception) {
                    if (output === directOutput && directPeer == null) {
                        Log.w(TAG, "Primary DATA writer failed; closing stale socket", error)
                        closeQuietly(directSocket)
                        continue
                    }
                    if (directPeer != null) {
                        Log.w(TAG, "Mesh DATA writer failed peer_id=$directPeer; closing stale socket", error)
                        meshSockets[directPeer]?.let(::closeQuietly)
                    } else {
                        Log.w(TAG, "Primary DATA writer failed; closing stale socket", error)
                        meshSockets[primaryPeerId]?.let(::closeQuietly)
                    }
                    continue
                }
                if (isPrimaryOutput && !flushImmediately) {
                    outputPending.set(true)
                }

                byteBatch += count
                packetBatch++
                if (packetBatch >= DATA_PLANE_ACCOUNTING_BATCH) {
                    pendingTxBytes.addAndGet(byteBatch)
                    byteBatch = 0
                    packetBatch = 0
                }
            }
            } catch (err: Exception) {
                if (err is CancellationException || !disconnectRequested.get()) throw err
            }
            if (disconnectRequested.get()) {
                kotlinx.coroutines.awaitCancellation()
            }
        }
        val pingRequests = launch(Dispatchers.IO) {
            TcpPeerRuntime.pingTarget.collectLatest { request ->
                pendingTppPings.clear()
                if (request == null) return@collectLatest
                while (isActive) {
                    val output = peerOutputs[request.peerId]
                    if (output == null) {
                        delay(3_000)
                        if (peerOutputs[request.peerId] == null) {
                            TcpPeerRuntime.recordPing(request.peerId, null)
                        }
                        continue
                    }
                    val identifier = nextTppPingId.incrementAndGet()
                    val sentAt = System.nanoTime()
                    pendingTppPings[identifier] = request.peerId to sentAt
                    val sent = runCatching {
                        synchronized(output) {
                            TcpPeerProtocol.writeTppControl(output, "TPP-PING", identifier, sentAt)
                        }
                    }.onFailure { error ->
                        Log.w(TAG, "TPP-PING send failed peer_id=${request.peerId}: ${error.message}")
                    }.isSuccess
                    if (!sent) {
                        pendingTppPings.remove(identifier)
                        TcpPeerRuntime.recordPing(request.peerId, null)
                        delay(1_000)
                        continue
                    }
                    launch {
                        delay(3_000)
                        pendingTppPings.remove(identifier)?.let { (peerId, _) ->
                            TcpPeerRuntime.recordPing(peerId, null)
                        }
                    }
                    delay(1_000)
                }
            }
        }
        val establishedAtMs = android.os.SystemClock.elapsedRealtime()
        val lastDataPlanePong = AtomicLong(System.nanoTime())
        val (dataPlaneLiveness, dataPlaneKeepalive) = if (runLiveness) {
            launchDataPlaneLivenessAndKeepalive(
                scope = this,
                label = "Primary",
                socket = directSocket,
                output = directOutput,
                lastPong = lastDataPlanePong,
            )
        } else {
            val watch = launch(Dispatchers.IO) {
                while (
                    isActive &&
                    isCoordinatorAlive() &&
                    !disconnectRequested.get() &&
                    !destroyed &&
                    connectionGeneration.get() == generation &&
                    !directSocket.isClosed &&
                    meshSockets[primaryPeerId] === directSocket
                ) {
                    delay(200)
                }
            }
            watch to launch(Dispatchers.IO) { kotlinx.coroutines.awaitCancellation() }
        }
        val addressRefreshJob = if (runAddressRefresh) launch(Dispatchers.IO) {
            try {
                while (true) {
                    delay(30_000)
                    val cur = currentAddressAssignment
                    synchronized(directOutput) {
                        directOutput.write(
                            AddressNegotiation.encodeGetAddr(
                                config.peerId,
                                currentIpv4 = cur?.let { "${it.ipv4.hostAddress}/${it.ipv4PrefixLength}" },
                                currentIpv6 = cur?.let { "${it.ipv6.hostAddress}/${it.ipv6PrefixLength}" },
                            ),
                        )
                        directOutput.flush()
                    }
                }
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                Log.w(TAG, "30s TPAP refresh failed; closing direct socket", error)
                closeQuietly(directSocket)
            }
        } else null
        val peerToTun = if (runPeerToTun) launch(Dispatchers.IO) {
            val packet = ByteArray(65_535)
            var byteBatch = 0L
            var packetBatch = 0
            try {
            while (true) {
                val packetLength = TcpPeerProtocol.readDataInto(
                    directInput,
                    packet,
                    directOutput,
                    { lastDataPlaneRx.set(System.nanoTime()) },
                    { lastDataPlanePong.set(System.nanoTime()) },
                    addrControl = { message ->
                        if (message.command == "BYE!" || message.command == "BYE-ACK") {
                            handleDataPlaneByeControl(primaryPeerId, directSocket, directOutput, message, config.peerId)
                        } else {
                            val cur = currentAddressAssignment
                        val updated = if (cur != null && message.command == "TPAP-REPLY") {
                            when (message.field("IP-Protocol")?.trim()?.lowercase()) {
                                "ipv4" -> AddressNegotiation.mergeTpapIpv4(
                                    cur,
                                    AddressNegotiation.parseTpapReplyIpv4(message),
                                )
                                "ipv6" -> AddressNegotiation.mergeTpapIpv6(
                                    cur,
                                    AddressNegotiation.parseTpapReplyIpv6(message),
                                )
                                else -> null
                            }
                        } else {
                            null
                        }
                        if (updated != null && updated != currentAddressAssignment) {
                                val newDescriptor = establishTunnel(config, updated)
                                if (newDescriptor != null) {
                                    val newStreams = publishTunnel(generation, newDescriptor, tunPackets)
                                    currentTunInput.set(newStreams.input)
                                    currentAddressAssignment = updated
                                    TcpPeerRuntime.update {
                                        it.copy(
                                            overlayIpv4 = updated.ipv4.hostAddress ?: "-",
                                            overlayIpv6 = updated.ipv6.hostAddress ?: "-",
                                        )
                                    }
                                    runCatching {
                                        writeCoordinatorControl(
                                            controlOutput,
                                            ControlMessage(
                                                "OVERLAY-UPDATE",
                                                linkedMapOf(
                                                    "Overlay-IPv4" to (updated.ipv4.hostAddress ?: ""),
                                                    "Overlay-IPv6" to (updated.ipv6.hostAddress ?: ""),
                                                ),
                                            ),
                                        )
                                    }.onFailure { err ->
                                        Log.w(TAG, "Failed to send Overlay-Update after TUN update: ${err.message}")
                                    }
                                    Log.i(
                                        TAG,
                                        "Updated Android VPN TUN in-place " +
                                            "IPv4=${updated.ipv4.hostAddress}/${updated.ipv4PrefixLength} " +
                                            "IPv6=${updated.ipv6.hostAddress}/${updated.ipv6PrefixLength}",
                                    )
                                }
                        }
                        }
                    },
                ) { command, identifier, timestamp ->
                    handleTppControl(primaryPeerId, command, identifier)
                }
                byteBatch += packetLength
                packetBatch++
                if (packetBatch >= DATA_PLANE_ACCOUNTING_BATCH) {
                    pendingRxBytes.addAndGet(byteBatch)
                    lastDataPlaneRx.lazySet(System.nanoTime())
                    byteBatch = 0
                    packetBatch = 0
                }
                val replyBytes = processInboundPacket(
                    packet, "primary", overlayIpv6, directOutput, tunPackets, packetLength,
                )
                if (replyBytes > 0) {
                    outputPending.set(true)
                    pendingTxBytes.addAndGet(replyBytes.toLong())
                }
            }
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                Log.w(TAG, "Primary peerToTun ended; keeping session alive for re-punch", error)
            }
        } else launch(Dispatchers.IO) { kotlinx.coroutines.awaitCancellation() }
        activePrimaryTunToPeer = tunToPeer
        try {
            // Wait for the primary direct socket side to finish. If only the
            // primary direct socket drops while the coordinator control session
            // is still healthy, keep tunToPeer, pingRequests, statistics,
            // direct listeners, and other mesh peers alive so the follow-up
            // PUNCH-GO reconnects in place without tearing down the session.
            select<Unit> {
                tunToPeer.onJoin { }
                peerToTun.onJoin { }
                outputFlusher.onJoin { }
                dataPlaneKeepalive.onJoin { }
                dataPlaneLiveness.onJoin { }
            }
        } finally {
            byeAckSignals.remove(primaryPeerId)?.complete(Unit)
            addressRefreshJob?.cancel()
            pingRequests.cancel()
            statistics.cancel()
            dataPlaneLiveness.cancel()
            dataPlaneKeepalive.cancel()
            outputFlusher.cancel()
            peerToTun.cancel()
            if (!runPeerToTun) tunToPeer.cancel()
            pendingTppPings.clear()
            closeQuietly(directSocket)
            val wasCleanBye = cleanByeSockets.remove(directSocket)
            val stillOwner = synchronized(meshAdoptionLock) {
                if (meshSockets[primaryPeerId] === directSocket) {
                    meshSocketKeys.remove(primaryPeerId)
                    meshEndpoints.remove(primaryPeerId)
                    meshCommitted.remove(primaryPeerId)
                    meshSockets.remove(primaryPeerId)
                    peerOutputs.remove(primaryPeerId)
                    true
                } else {
                    false
                }
            }
            if (this@TcpPeerVpnService.directSocket === directSocket) {
                this@TcpPeerVpnService.directSocket = null
            }
            if (activePrimaryTunToPeer === tunToPeer) {
                activePrimaryTunToPeer = null
            }
            val elapsedMs = android.os.SystemClock.elapsedRealtime() - establishedAtMs
            val primaryFamily = if (directSocket.localAddress is Inet6Address) DirectFamily.IPV6 else DirectFamily.IPV4
            val keepSessionAlive = !disconnectRequested.get() &&
                !destroyed &&
                activeServiceInstance.get() === this@TcpPeerVpnService &&
                !tunToPeer.isCompleted &&
                isCoordinatorAlive()
            if (!wasCleanBye && !disconnectRequested.get()) {
                val rstAddr = directSocket.inetAddress?.hostAddress?.substringBefore('%').orEmpty()
                val rstPort = directSocket.port
                if (rstAddr.isNotEmpty() && rstPort in 1..65535) {
                    lastRstEndpoints[primaryPeerId] = rstAddr to rstPort
                }
                val dropReason = if (elapsedMs < 15_000L) "primary-early-close" else "primary-reset-or-drop"
                rotateDirectPort(primaryFamily, activeDirectPorts[primaryFamily] ?: 7444, dropReason)
                if (stillOwner && keepSessionAlive) {
                    val replacementAlive = synchronized(meshAdoptionLock) {
                        meshSockets[primaryPeerId]?.takeUnless { it.isClosed } != null
                    }
                    notifyCoordinatorConnectionDied(primaryPeerId, dropReason)
                    val punchReadySent = activeCoordinatorOutput?.takeIf { isCoordinatorAlive() }?.let { output ->
                        runCatching {
                            writeCoordinatorControl(
                                output,
                                ControlMessage("PUNCH-READY", mapOf("Peer-ID" to primaryPeerId)),
                            )
                        }.isSuccess
                    } ?: false
                    if (!punchReadySent) {
                        Log.w(TAG, "Failed to send PUNCH-READY after primary direct drop; reconnecting coordinator")
                        coordinatorDead.set(true)
                        closeQuietly(coordinatorSocket)
                        tunToPeer.cancel()
                    } else if (!replacementAlive) {
                        Log.w(TAG, "Primary direct connection lost ($dropReason); closed VPN tunnel, keeping coordinator session")
                        closeTunnelOnly()
                        TcpPeerRuntime.update { state ->
                            val updatedDevices = state.devices.map { d ->
                                if (d.peerId == primaryPeerId) d.copy(connectedUsing = "-", transport = "-") else d
                            }
                            if (state.status == ConnectionStatus.TCP6_DIRECT || state.status == ConnectionStatus.TCP4_DIRECT) {
                                state.copy(
                                    status = ConnectionStatus.NO_DIRECT_CONNECTION,
                                    endpoint = "-",
                                    overlayIpv4 = "-",
                                    overlayIpv6 = "-",
                                    connectedAtMillis = null,
                                    detail = "The direct connection was lost. Reconnecting.",
                                    devices = updatedDevices,
                                )
                            } else {
                                state.copy(devices = updatedDevices)
                            }
                        }
                        updateNotification(ConnectionStatus.NO_DIRECT_CONNECTION)
                    }
                }
            }
            tunToPeer.cancel()
            pingRequests.cancel()
            addressRefreshJob?.cancel()
            statistics.cancel()
            closeQuietly(currentTunInput.get())
        }
    }

    private fun familyPool(family: DirectFamily, basePort: Int): List<Int> {
        val pool = if (family == DirectFamily.IPV6) activePortPoolV6 else activePortPoolV4
        return pool.ifEmpty { (0 until 8).map { basePort + it } }
    }

    private fun preferredDirectPort(family: DirectFamily, basePort: Int): Int {
        val pool = familyPool(family, basePort)
        val offset = preferredPortOffsets[family] ?: 0
        return pool[offset % pool.size]
    }

    private fun orderedPortPool(family: DirectFamily, basePort: Int): List<Int> {
        val pool = familyPool(family, basePort)
        val offset = preferredPortOffsets[family] ?: 0
        return pool.indices.map { i -> pool[(offset + i) % pool.size] }
    }

    private fun rotateDirectPort(family: DirectFamily, currentOrBasePort: Int, reason: String): Int {
        val pool = familyPool(family, currentOrBasePort)
        val nextOffset = ((preferredPortOffsets[family] ?: 0) + 1) % pool.size
        preferredPortOffsets[family] = nextOffset
        val nextPort = pool[nextOffset]
        activeDirectPorts[family] = nextPort
        Log.w(TAG, "Rotating ${familyLabel(family)} direct port to $nextPort ($reason)")
        return nextPort
    }

    private fun launchDataPlaneLivenessAndKeepalive(
        scope: CoroutineScope,
        label: String,
        socket: Socket,
        output: java.io.OutputStream,
        lastPong: AtomicLong,
    ): Pair<Job, Job> {
        val liveness = scope.launch(Dispatchers.IO) {
            // Verify the newly established path 4 times with IS-TCP-ALIVE?
            // so any immediate or delayed CGNAT RST/stale mapping drops fast.
            var consecutiveMisses = 0
            for (attempt in 1..4) {
                val probeSentAtNs = System.nanoTime()
                try {
                    synchronized(output) { TcpPeerProtocol.writeDataPlaneControl(output, "IS-TCP-ALIVE?") }
                } catch (error: Exception) {
                    if (error is CancellationException) throw error
                    Log.w(TAG, "$label IS-TCP-ALIVE? send failed on probe $attempt/4; closing socket", error)
                    closeQuietly(socket)
                    return@launch
                }
                delay(2_000)
                if (lastPong.get() < probeSentAtNs) {
                    consecutiveMisses++
                    if (consecutiveMisses >= 3) {
                        Log.w(TAG, "$label IS-TCP-ALIVE? timeout on probe $attempt/4 ($consecutiveMisses consecutive misses); closing stale/CGNAT-reset socket")
                        closeQuietly(socket)
                        return@launch
                    }
                    Log.w(TAG, "$label IS-TCP-ALIVE? delayed on probe $attempt/4 ($consecutiveMisses/3); keeping socket alive")
                } else {
                    consecutiveMisses = 0
                }
            }
            while (true) {
                delay(1_000)
                if (System.nanoTime() - lastPong.get() >= 45_000_000_000L) {
                    val beforeProbe = lastPong.get()
                    Log.w(TAG, "$label data-plane PONG missing; sending final liveness probe")
                    val probe = scope.launch(Dispatchers.IO) {
                        try {
                            synchronized(output) { TcpPeerProtocol.writeDataPlaneControl(output, "PING") }
                        } catch (error: Exception) {
                            if (error is CancellationException) throw error
                            Log.w(TAG, "$label final liveness probe failed; closing socket", error)
                            closeQuietly(socket)
                        }
                    }
                    delay(10_000)
                    if (lastPong.get() <= beforeProbe) {
                        Log.w(TAG, "$label data-plane PONG timeout after final probe; closing socket")
                        closeQuietly(socket)
                        probe.cancel()
                        return@launch
                    }
                    probe.cancel()
                }
            }
        }
        val keepalive = scope.launch(Dispatchers.IO) {
            try {
                while (true) {
                    delay(15_000)
                    synchronized(output) { TcpPeerProtocol.writeDataPlaneControl(output, "PING") }
                }
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                Log.w(TAG, "$label keepalive writer failed; closing stale socket", error)
                closeQuietly(socket)
            }
        }
        return liveness to keepalive
    }

    private fun packetDestination(packet: ByteArray, length: Int): String? {
        if (length < 1) return null
        return runCatching {
            when (packet[0].toInt().ushr(4)) {
                4 -> if (length >= 20) InetAddress.getByAddress(packet.copyOfRange(16, 20)).hostAddress else null
                6 -> if (length >= 40) InetAddress.getByAddress(packet.copyOfRange(24, 40)).hostAddress else null
                else -> null
            }
        }.getOrNull()
    }

    private fun isTcpControlPacket(packet: ByteArray, length: Int): Boolean {
        if (length < 1) return false
        val tcpOffset: Int
        val packetLength: Int
        when (packet[0].toInt().ushr(4)) {
            4 -> {
                if (length < 40 || packet[9].toInt() and 0xff != 6) return false
                tcpOffset = (packet[0].toInt() and 0x0f) * 4
                packetLength = ((packet[2].toInt() and 0xff) shl 8) or
                    (packet[3].toInt() and 0xff)
            }
            6 -> {
                if (length < 60 || packet[6].toInt() and 0xff != 6) return false
                tcpOffset = 40
                packetLength = 40 + (((packet[4].toInt() and 0xff) shl 8) or
                    (packet[5].toInt() and 0xff))
            }
            else -> return false
        }
        if (tcpOffset + 20 > length || packetLength > length) return false
        val tcpHeaderLength = (packet[tcpOffset + 12].toInt().ushr(4) and 0x0f) * 4
        if (tcpHeaderLength < 20 || tcpOffset + tcpHeaderLength > packetLength) return false
        return tcpOffset + tcpHeaderLength == packetLength
    }

    private fun connectionKey(socket: Socket): String = listOf(
        socket.localSocketAddress?.toString().orEmpty(),
        socket.remoteSocketAddress?.toString().orEmpty(),
    ).sorted().joinToString("|")

    private fun formatSocketEndpoint(socket: Socket): String {
        val address = socket.inetAddress ?: return "-"
        return formatEndpoint(address, socket.port)
    }

    private fun socketToken(socket: Any): String =
        "${socket.javaClass.simpleName}@${Integer.toHexString(System.identityHashCode(socket))}"

    private fun socketFamily(socket: Socket): String =
        if (socket.inetAddress is Inet6Address) "TCP6" else "TCP4"

    private fun familyLabel(family: DirectFamily): String =
        if (family == DirectFamily.IPV6) "TCP6" else "TCP4"

    private fun networkAddress(address: Inet4Address, prefixLength: Int): InetAddress {
        val bytes = address.address
        for (index in bytes.indices) {
            val bits = (prefixLength - index * 8).coerceIn(0, 8)
            val mask = if (bits == 0) 0 else (0xFF shl (8 - bits)) and 0xFF
            bytes[index] = (bytes[index].toInt() and mask).toByte()
        }
        return InetAddress.getByAddress(bytes)
    }

    private fun networkPrefixSignature(address: InetAddress, prefixLength: Int): String {
        val bytes = address.address.copyOf()
        for (index in bytes.indices) {
            val bits = (prefixLength - index * 8).coerceIn(0, 8)
            val mask = if (bits == 0) 0 else (0xFF shl (8 - bits)) and 0xFF
            bytes[index] = (bytes[index].toInt() and mask).toByte()
        }
        return "${InetAddress.getByAddress(bytes).hostAddress}/$prefixLength"
    }

    private fun handleDataPlaneByeControl(
        peerId: String,
        socket: Socket,
        output: java.io.OutputStream?,
        message: ControlMessage,
        myPeerId: String,
    ) {
        cleanByeSockets.add(socket)
        if (message.command == "BYE!") {
            if (output != null) {
                runCatching {
                    synchronized(output) {
                        TcpPeerProtocol.writeControl(output, ControlMessage("BYE-ACK"))
                        output.flush()
                    }
                }
            }
            closeWithReset(socket)
        } else if (message.command == "BYE-ACK") {
            Log.i(TAG, "Received BYE-ACK from peer=$peerId")
            byeAckSignals.remove(peerId)?.complete(Unit)
            closeWithReset(socket)
        }
    }

    private fun closeWithReset(socket: Socket?) {
        if (socket == null) return
        runCatching { socket.setSoLinger(true, 0) }
        runCatching { socket.close() }
    }

    private fun disconnect() {
        setConnectionDesired(false)
        disconnectRequested.set(true)
        restartRequested.set(false)
        pendingRestartJob?.cancel()
        pendingRestartJob = null
        pendingDisconnectJob?.cancel()
        pendingDisconnectJob = null
        val config = activeVpnConfig
        val coordSock = coordinatorSocket
        val coordOut = activeCoordinatorOutput
        val dirSock = directSocket
        val meshCopy = meshSockets.toMap()
        val mappingCopy = endpointMappingSockets.toMap()
        val peerOuts = activePeerOutputs.toMap()
        val myPeerId = config?.peerId.orEmpty()
        val hasActiveSockets = (coordSock != null && !coordSock.isClosed) ||
            (dirSock != null && !dirSock.isClosed) ||
            meshCopy.values.any { !it.isClosed } ||
            mappingCopy.values.any { !it.isClosed }
        val disconnectGeneration = connectionGeneration.incrementAndGet()
        val stoppedJob = connectionJob
        connectionJob = null
        stoppedJob?.cancel()

        if (!destroyed && activeServiceInstance.get() === this) {
            TcpPeerRuntime.replace(VpnRuntimeState())
            TcpPeerRuntime.setServiceActive(false)
        }
        closeTunnelOnly()
        if (!hasActiveSockets || myPeerId.isEmpty()) {
            stoppedJob?.cancel()
            closeResources()
            releaseConnectionWakeLock()
            removeForegroundNotification()
            stopAfterConnectivityRefresh()
            return
        }

        // Keep foreground service alive in background up to 15s while waiting for BYE-ACKs,
        // then send TCP RST and stop the background service.
        showForeground(ConnectionStatus.DISCONNECTED)
        pendingDisconnectJob = serviceScope.launch(Dispatchers.IO) {
            val targets = mutableListOf<Pair<String, Socket>>()
            val directPeerId = config?.targetPeerId
            if (dirSock != null && !dirSock.isClosed && directPeerId != null) {
                val out = peerOuts[directPeerId]
                if (out != null) {
                    val ack = CompletableDeferred<Unit>()
                    byeAckSignals[directPeerId] = ack
                    cleanByeSockets.add(dirSock)
                    targets.add(directPeerId to dirSock)
                    runCatching {
                        synchronized(out) {
                            TcpPeerProtocol.writeControl(out, ControlMessage("BYE!"))
                            out.flush()
                        }
                    }.onFailure { ack.complete(Unit) }
                }
            }
            meshCopy.forEach { (peerId, sock) ->
                if (peerId != directPeerId && !sock.isClosed) {
                    val out = peerOuts[peerId]
                    if (out != null) {
                        val ack = CompletableDeferred<Unit>()
                        byeAckSignals[peerId] = ack
                        cleanByeSockets.add(sock)
                        targets.add(peerId to sock)
                        runCatching {
                            synchronized(out) {
                                TcpPeerProtocol.writeControl(out, ControlMessage("BYE!"))
                                out.flush()
                            }
                        }.onFailure { ack.complete(Unit) }
                    }
                }
            }
            if (coordSock != null && !coordSock.isClosed && coordOut != null) {
                val ack = CompletableDeferred<Unit>()
                byeAckSignals["coordinator"] = ack
                cleanByeSockets.add(coordSock)
                targets.add("coordinator" to coordSock)
                runCatching {
                    writeCoordinatorControl(coordOut, ControlMessage("BYE!"))
                }.onFailure { ack.complete(Unit) }
            }
            mappingCopy.forEach { (key, sock) ->
                if (!sock.isClosed) {
                    val mapKey = "mapping:${key.first}:${key.second}"
                    val ack = CompletableDeferred<Unit>()
                    byeAckSignals[mapKey] = ack
                    cleanByeSockets.add(sock)
                    targets.add(mapKey to sock)
                    runCatching {
                        synchronized(sock) {
                            val out = sock.getOutputStream()
                            TcpPeerProtocol.writeControl(out, ControlMessage("BYE!"))
                            out.flush()
                        }
                    }.onFailure { ack.complete(Unit) }
                }
            }
            Log.i(TAG, "Waiting BYE-ACK for targets=${targets.map { it.first }}")
            val completedAll = withTimeoutOrNull(BYE_ACK_TIMEOUT_MS) {
                targets.forEach { (key, _) ->
                    byeAckSignals[key]?.await()
                }
                true
            } ?: false
            Log.i(TAG, "Finished BYE-ACK wait completedAll=$completedAll pending=${byeAckSignals.keys}")
            targets.forEach { (key, sock) ->
                byeAckSignals.remove(key)
                closeWithReset(sock)
            }
            if (connectionGeneration.get() == disconnectGeneration && disconnectRequested.get()) {
                closeResources()
                releaseConnectionWakeLock()
                removeForegroundNotification()
                stopAfterConnectivityRefresh()
            }
        }
    }

    private fun stopAfterConnectivityRefresh() {
        if (destroyed || activeServiceInstance.get() !== this) return
        val stopGeneration = connectionGeneration.get()
        if (stopRefreshStarted.compareAndSet(false, true)) {
            refreshConnectivityThenStop(stopGeneration)
        }
    }

    /**
     * Old Android builds may suspend the application CPU while leaving the
     * VPN service and its TCP sockets registered. The coordinator then sends
     * its liveness probe to a socket whose userspace reader cannot run, marks
     * the peer offline, and the client only observes EOF after the device is
     * woken. Keep the CPU available for the lifetime of an explicitly active
     * VPN session; this does not keep the display on.
     */
    @Synchronized
    private fun acquireConnectionWakeLock() {
        val existing = connectionWakeLock
        if (existing?.isHeld != true) {
            connectionWakeLock = (getSystemService(POWER_SERVICE) as PowerManager)
                .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "$packageName:TcpPeerConnection")
                .apply {
                    setReferenceCounted(false)
                    acquire()
                }
            Log.i(TAG, "Connection wake lock acquired")
        }
        val existingWifi = connectionWifiLock
        if (existingWifi?.isHeld != true) {
            val wifiManager = applicationContext.getSystemService(WIFI_SERVICE) as? WifiManager
            val lockType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                @Suppress("DEPRECATION")
                WifiManager.WIFI_MODE_FULL_HIGH_PERF
            } else {
                @Suppress("DEPRECATION")
                WifiManager.WIFI_MODE_FULL
            }
            connectionWifiLock = wifiManager?.createWifiLock(lockType, "$packageName:TcpPeerWifi")?.apply {
                setReferenceCounted(false)
                acquire()
            }
            Log.i(TAG, "Connection wifi lock acquired")
        }
    }

    @Synchronized
    private fun releaseConnectionWakeLock() {
        connectionWakeLock?.let { wakeLock ->
            if (wakeLock.isHeld) wakeLock.release()
        }
        connectionWakeLock = null
        connectionWifiLock?.let { wifiLock ->
            if (wifiLock.isHeld) wifiLock.release()
        }
        connectionWifiLock = null
        Log.i(TAG, "Connection wake and wifi locks released")
    }

    /**
     * ConnectivityService can retain its system VPN notification after the
     * TUN and routes are already gone. It refreshes as soon as another
     * network-aware app registers an Internet request. Issue that same non-VPN
     * request before stopping the service on every supported Android version.
     */
    private fun refreshConnectivityThenStop(stopGeneration: Long) {
        val finished = AtomicBoolean(false)
        lateinit var callback: ConnectivityManager.NetworkCallback

        fun finish() {
            if (!finished.compareAndSet(false, true)) return
            runCatching { connectivityManager.unregisterNetworkCallback(callback) }
            if (!destroyed && activeServiceInstance.get() === this && disconnectRequested.get() && connectionGeneration.get() == stopGeneration) {
                val idToStop = latestStartId
                Log.i(TAG, "Stopping service via stopSelf(startId=$idToStop) for generation=$stopGeneration")
                if (idToStop >= 0) stopSelf(idToStop) else stopSelf()
            } else {
                Log.i(TAG, "Ignoring stale stopSelf() for generation=$stopGeneration (current=${connectionGeneration.get()}, disconnect=${disconnectRequested.get()}, destroyed=$destroyed)")
            }
        }

        callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = finish()
            override fun onUnavailable() = finish()
        }
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching {
            connectivityManager.requestNetwork(request, callback)
            serviceScope.launch {
                delay(NETWORK_REFRESH_TIMEOUT_MS.toLong())
                finish()
            }
        }.onFailure { finish() }
    }

    /**
     * Blocking socket and VPN setup calls do not observe coroutine cancellation
     * until they return. Publish each newly created resource atomically with a
     * generation check so a cancelled API 28 attempt cannot resurrect the VPN
     * after ACTION_DISCONNECT has already closed the previous resources.
     */
    @Synchronized
    private fun publishCoordinatorSocket(generation: Long, socket: Socket): Socket {
        inFlightSockets.remove(socket)
        if (disconnectRequested.get() || connectionGeneration.get() != generation) {
            closeQuietly(socket)
            throw CancellationException("Coordinator socket belongs to a cancelled connection")
        }
        coordinatorDead.set(false)
        coordinatorSocket = socket
        return socket
    }

    @Synchronized
    private fun publishDirectSocket(generation: Long, socket: Socket): Socket {
        inFlightSockets.remove(socket)
        if (disconnectRequested.get() || connectionGeneration.get() != generation) {
            closeQuietly(socket)
            throw CancellationException("Direct socket belongs to a cancelled connection")
        }
        directSocket = socket
        return socket
    }

    @Synchronized
    private fun publishTunnel(
        generation: Long,
        descriptor: ParcelFileDescriptor,
        tunSink: TunPacketSink? = null,
    ): TunStreams {
        if (disconnectRequested.get() || connectionGeneration.get() != generation) {
            closeQuietly(descriptor)
            throw CancellationException("VPN interface belongs to a cancelled connection")
        }
        // Give each stream its own duplicated descriptor. Sharing the exact
        // FileDescriptor object lets a stream close invalidate that object
        // before ParcelFileDescriptor.close() reaches the owning TUN fd on
        // Android 9's libcore implementation.
        val inputDescriptor = ParcelFileDescriptor.dup(descriptor.fileDescriptor)
        val outputDescriptor = try {
            ParcelFileDescriptor.dup(descriptor.fileDescriptor)
        } catch (error: Exception) {
            closeQuietly(inputDescriptor)
            closeQuietly(descriptor)
            throw error
        }
        val input = ParcelFileDescriptor.AutoCloseInputStream(inputDescriptor)
        val output = ParcelFileDescriptor.AutoCloseOutputStream(outputDescriptor)
        val prevTunnel = tunnel
        val prevInput = tunnelInput
        val prevOutput = tunnelOutput
        tunnel = descriptor
        tunnelInput = input
        tunnelOutput = output
        tunSink?.replaceOutput(output)
        underlyingNetwork?.let { runCatching { setUnderlyingNetworks(arrayOf(it)) } }
        closeQuietly(prevInput)
        closeQuietly(prevOutput)
        closeQuietly(prevTunnel)
        return TunStreams(input, output)
    }

    @Synchronized
    private fun closeTunnelOnly() {
        runCatching { setUnderlyingNetworks(null) }
        TcpPeerRuntime.stopContinuousPing()
        closeQuietly(tunnelInput)
        tunnelInput = null
        closeQuietly(tunnelOutput)
        tunnelOutput = null
        closeQuietly(tunnel)
        tunnel = null
    }

    private fun directPunchRetryMessage(error: Throwable): String {
        var current: Throwable? = error
        while (current != null) {
            val msg = current.message.orEmpty()
            if (
                msg.contains("ECONNREFUSED", ignoreCase = true) ||
                msg.contains("ECONNRESET", ignoreCase = true) ||
                msg.contains("refused", ignoreCase = true) ||
                msg.contains("reset", ignoreCase = true)
            ) {
                return "Direct punch received RST; retrying peer-to-peer connection."
            }
            current = current.cause
        }
        return "Direct punch timed out; retrying peer-to-peer connection."
    }

    @Synchronized
    private fun closeResources() {
        closeTunnelOnly()
        closeQuietly(directSocket)
        directSocket = null
        meshSockets.values.forEach(::closeQuietly)
        meshSockets.clear()
        meshSocketKeys.clear()
        meshEndpoints.clear()
        meshCommitted.clear()
        meshConnecting.clear()
        meshPunchActive.clear()
        meshReadySentAt.clear()
        lastRstEndpoints.clear()
        preferredPortOffsets.clear()
        activeDirectPorts.clear()
        activePortPoolV4 = emptyList()
        activePortPoolV6 = emptyList()
        inFlightSockets.forEach(::closeQuietly)
        inFlightSockets.clear()
        closeEndpointMappingSockets()
        closeDirectListeners()
        closeQuietly(coordinatorSocket)
        coordinatorDead.set(true)
        coordinatorSocket = null
        activeCoordinatorOutput = null
        byeAckSignals.clear()
        cleanByeSockets.clear()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notification_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply { description = getString(R.string.notification_channel_description) }
        getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
    }

    @Suppress("DEPRECATION")
    private fun removeForegroundNotification() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            stopForeground(true)
        }
    }

    private fun notification(status: ConnectionStatus): Notification {
        val activityIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val disconnectIntent = PendingIntent.getService(
            this, 1, Intent(this, TcpPeerVpnService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_launcher_monochrome)
            .setContentTitle("TCPeer")
            .setContentText(status.label)
            .setOngoing(status != ConnectionStatus.NO_DIRECT_CONNECTION)
            .setContentIntent(activityIntent)
            .addAction(0, "Disconnect", disconnectIntent)
            .build()
    }

    private fun showForeground(status: ConnectionStatus) {
        val value = notification(status)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIFICATION_ID, value, ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE)
        } else {
            startForeground(NOTIFICATION_ID, value)
        }
    }

    private fun updateNotification(status: ConnectionStatus) {
        val permitted = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            ContextCompat.checkSelfPermission(this, android.Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        if (permitted) {
            runCatching { NotificationManagerCompat.from(this).notify(NOTIFICATION_ID, notification(status)) }
        }
    }

    private fun formatEndpoint(address: InetAddress, port: Int): String =
        if (address is Inet6Address) "[${address.hostAddress?.substringBefore('%')}]:$port" else "${address.hostAddress}:$port"

    private fun normalizeEndpointAddress(value: String): String {
        val parsed = runCatching { InetAddress.getByName(value.substringBefore('%')) }.getOrNull()
        if (parsed is Inet6Address) {
            val bytes = parsed.address
            val mapped = bytes.size == 16 &&
                bytes.take(10).all { it == 0.toByte() } &&
                bytes[10] == 0xff.toByte() && bytes[11] == 0xff.toByte()
            if (mapped) {
                return InetAddress.getByAddress(bytes.copyOfRange(12, 16)).hostAddress.orEmpty()
            }
        }
        return value.substringBefore('%')
    }

    private fun closeQuietly(value: Closeable?) {
        runCatching { value?.close() }
    }

    companion object {
        private val activeServiceInstance = java.util.concurrent.atomic.AtomicReference<TcpPeerVpnService?>(null)
        const val ACTION_CONNECT = "com.tcppeer.android.CONNECT"
        const val ACTION_DISCONNECT = "com.tcppeer.android.DISCONNECT"
        const val ACTION_RENAME_DEVICE = "com.tcppeer.android.RENAME_DEVICE"
        const val EXTRA_DEVICE_NAME = "device_name"
        private const val CHANNEL_ID = "tcppeer_vpn"
        private const val NOTIFICATION_ID = 7443
        private const val COORDINATOR_TIMEOUT_MS = 35_000
        private const val DIRECT_SOCKET_BUFFER_BYTES = 8 * 1024 * 1024
        private const val DIRECT_STREAM_BUFFER_BYTES = 1024 * 1024
        private const val DIRECT_FLUSH_INTERVAL_MS = 2L
        private const val TUN_POLL_MS = 250
        private const val NETWORK_REFRESH_TIMEOUT_MS = 1_000
        private const val DATA_PLANE_ACCOUNTING_BATCH = 64
        private const val DEVICE_REFRESH_INTERVAL_MS = 5_000L
        private const val COORDINATOR_LIST_STALE_MS = 15_000L
        private const val BYE_ACK_TIMEOUT_MS = 15_000L
        private const val MESH_PUNCH_RETRY_MS = 5_000L
        private const val SERVICE_STATE_PREFERENCES = "tcppeer_service_state"
        private const val CONNECTION_DESIRED_KEY = "connection_desired"
        private const val ANDROID_AUTO_PACKAGE = "com.google.android.projection.gearhead"
        private const val TAG = "TCPeerVpnService"
    }
}
