package com.vialync.android.transfer

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities

/** Transport we care about for the "仅 Wi-Fi 下载" policy (ANDROID-P1-09). */
internal enum class DownloadTransport {
    WIFI,
    CELLULAR,
    ETHERNET,
    VPN,
    OTHER,
}

/**
 * Snapshot of the default network. [underlying] is only filled for a VPN, with the visible
 * Wi-Fi/Ethernet networks the VPN may run on, because `isActiveNetworkMetered` alone cannot tell
 * whether a VPN transports cellular traffic.
 */
internal data class DownloadNetworkState(
    val metered: Boolean,
    val transports: Set<DownloadTransport>,
    val underlying: List<DownloadNetworkState> = emptyList(),
)

/**
 * Decides whether a download may open a tunnel. Pure so it can be unit-tested; every unknown or
 * failed lookup is fail-closed.
 *
 * Rule (ANDROID-P1-09): allowed = unmetered AND (Wi-Fi/Ethernet transport, or a VPN whose visible
 * underlying network is itself allowed). Mobile data is never allowed.
 */
internal object DownloadNetworkPolicy {

    fun allows(wifiOnly: Boolean, state: DownloadNetworkState?): Boolean {
        if (!wifiOnly) return true
        state ?: return false
        if (state.metered) return false
        if (DownloadTransport.WIFI in state.transports || DownloadTransport.ETHERNET in state.transports) {
            return true
        }
        if (DownloadTransport.VPN in state.transports) {
            return state.underlying.any { allows(wifiOnly = true, state = it) }
        }
        return false
    }

    /** Reads the default network; any exception or missing capability yields null (denied). */
    @Suppress("DEPRECATION") // allNetworks is the only public way to see the network under a VPN.
    fun read(context: Context): DownloadNetworkState? = runCatching {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val active = cm.activeNetwork ?: return@runCatching null
        val caps = cm.getNetworkCapabilities(active) ?: return@runCatching null
        val transports = caps.transports()
        val metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
        val underlying = if (DownloadTransport.VPN in transports) {
            cm.allNetworks
                .filter { it != active }
                .mapNotNull { cm.getNetworkCapabilities(it) }
                .filter {
                    val t = it.transports()
                    DownloadTransport.WIFI in t || DownloadTransport.ETHERNET in t
                }
                .map {
                    DownloadNetworkState(
                        metered = !it.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
                        transports = it.transports(),
                    )
                }
        } else {
            emptyList()
        }
        DownloadNetworkState(metered = metered, transports = transports, underlying = underlying)
    }.getOrNull()

    private fun NetworkCapabilities.transports(): Set<DownloadTransport> = buildSet {
        if (hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) add(DownloadTransport.WIFI)
        if (hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) add(DownloadTransport.CELLULAR)
        if (hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) add(DownloadTransport.ETHERNET)
        if (hasTransport(NetworkCapabilities.TRANSPORT_VPN)) add(DownloadTransport.VPN)
        if (isEmpty()) add(DownloadTransport.OTHER)
    }
}
