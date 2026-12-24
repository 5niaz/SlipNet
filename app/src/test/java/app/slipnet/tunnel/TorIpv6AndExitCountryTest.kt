package app.slipnet.tunnel

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Tor IPv4-only policy and Tor exit-country torrc lines (pure JVM). */
class TorIpv6AndExitCountryTest {
    @After fun reset() { Ipv6Policy.allowIpv6 = false }

    @Test fun torFacingAppsIsAlwaysIpv4Only() {
        assertFalse(Ipv6Policy.allowFor(settingAllowsIpv6 = true, torFacesApps = true))
        assertFalse(Ipv6Policy.allowFor(settingAllowsIpv6 = false, torFacesApps = true))
        assertTrue(Ipv6Policy.allowFor(settingAllowsIpv6 = true, torFacesApps = false))
        assertFalse(Ipv6Policy.allowFor(settingAllowsIpv6 = false, torFacesApps = false))
    }

    @Test fun aaaaIsAnsweredLocallyWhenIpv6Blocked() {
        val aaaa = TorStreamCheck.query("example.com", 1, 28)
        val a = TorStreamCheck.query("example.com", 2, 1)
        Ipv6Policy.allowIpv6 = Ipv6Policy.allowFor(true, torFacesApps = true)
        assertTrue(Ipv6Policy.blockAaaa(aaaa))
        assertFalse(Ipv6Policy.blockAaaa(a))
        assertTrue(Ipv6Policy.rejectIpv6Connect())
        val resp = DnsUtils.buildAAAANoDataResponse(aaaa)!!
        assertEquals(0, resp[3].toInt() and 0x0f) // NOERROR
        assertEquals(0, ((resp[6].toInt() and 0xff) shl 8) or (resp[7].toInt() and 0xff)) // no answers
    }

    @Test fun exitCountriesNormalizeAndTorrc() {
        assertEquals("", TorExitCountries.normalize(""))
        assertEquals("de,nl,us", TorExitCountries.normalize(" DE, {nl} ;us,de,xyz,1a"))
        assertEquals(emptyList<String>(), TorExitCountries.torrcLines("  "))
        assertEquals(listOf("ExitNodes {de},{nl}", "StrictNodes 1"), TorExitCountries.torrcLines("de,NL"))
        assertEquals("Auto", TorExitCountries.label(""))
        assertEquals("\uD83C\uDDE9\uD83C\uDDEA", TorExitCountries.flag("de"))
        assertEquals("Germany", TorExitCountries.name("de"))
        assertTrue(TorExitCountries.CODES.all { it.length == 2 && it == it.lowercase() })
    }
}
