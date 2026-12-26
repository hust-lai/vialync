package com.vialync.android.transfer

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** ANDROID-P1-09: the Wi-Fi-only decision is pure and fail-closed. */
class DownloadNetworkPolicyTest {

    @Test
    fun unrestrictedSettingAlwaysAllows() {
        assertTrue(DownloadNetworkPolicy.allows(false, null))
        assertTrue(DownloadNetworkPolicy.allows(false, state(metered = true, DownloadTransport.CELLULAR)))
    }

    @Test
    fun unmeteredWifiAndEthernetAreAllowed() {
        assertTrue(DownloadNetworkPolicy.allows(true, state(metered = false, DownloadTransport.WIFI)))
        assertTrue(DownloadNetworkPolicy.allows(true, state(metered = false, DownloadTransport.ETHERNET)))
    }

    @Test
    fun cellularAndMeteredWifiAreDenied() {
        assertFalse(DownloadNetworkPolicy.allows(true, state(metered = false, DownloadTransport.CELLULAR)))
        assertFalse(DownloadNetworkPolicy.allows(true, state(metered = true, DownloadTransport.WIFI)))
    }

    @Test
    fun unknownTransportIsDenied() {
        assertFalse(DownloadNetworkPolicy.allows(true, state(metered = false, DownloadTransport.OTHER)))
        assertFalse(DownloadNetworkPolicy.allows(true, state(metered = false)))
    }

    @Test
    fun failedQueryIsDenied() {
        assertFalse(DownloadNetworkPolicy.allows(true, null))
    }

    @Test
    fun vpnFollowsItsUnderlyingNetwork() {
        val overWifi = state(
            metered = false,
            DownloadTransport.VPN,
            underlying = listOf(state(metered = false, DownloadTransport.WIFI)),
        )
        val overCellular = state(
            metered = false,
            DownloadTransport.VPN,
            underlying = listOf(state(metered = false, DownloadTransport.CELLULAR)),
        )
        val unknownUnderlying = state(metered = false, DownloadTransport.VPN)

        assertTrue(DownloadNetworkPolicy.allows(true, overWifi))
        assertFalse(DownloadNetworkPolicy.allows(true, overCellular))
        assertFalse("a VPN with no visible underlying network stays fail-closed", DownloadNetworkPolicy.allows(true, unknownUnderlying))
    }

    @Test
    fun meteredVpnIsDeniedEvenOverWifi() {
        val state = state(
            metered = true,
            DownloadTransport.VPN,
            underlying = listOf(state(metered = false, DownloadTransport.WIFI)),
        )

        assertFalse(DownloadNetworkPolicy.allows(true, state))
    }

    private fun state(
        metered: Boolean,
        vararg transports: DownloadTransport,
        underlying: List<DownloadNetworkState> = emptyList(),
    ) = DownloadNetworkState(
        metered = metered,
        transports = transports.toSet(),
        underlying = underlying,
    )
}
