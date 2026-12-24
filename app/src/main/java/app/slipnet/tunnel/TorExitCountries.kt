package app.slipnet.tunnel

import java.util.Locale

/**
 * Tor exit country selection (no Android deps).
 *
 * Stored in ServerProfile.torExitCountries as comma-separated lowercase
 * ISO 3166-1 alpha-2 codes ("de,nl"); empty = Auto (Tor picks any exit).
 * In torrc it becomes "ExitNodes {de},{nl}" + "StrictNodes 1", so Tor only
 * builds exit circuits through relays in those countries (needs the GeoIP
 * files, which SnowflakeBridge extracts).
 */
object TorExitCountries {
    /** Countries with a useful number of Tor exit relays, most common first. */
    val CODES: List<String> = listOf(
        "de", "nl", "us", "fr", "ch", "se", "fi", "at", "gb", "ca",
        "ro", "pl", "no", "lu", "is", "dk", "cz", "es", "it", "be",
        "bg", "md", "ua", "lt", "lv", "ee", "hu", "sk", "si", "hr",
        "rs", "gr", "pt", "ie", "jp", "sg", "hk", "kr", "tw", "au",
        "nz", "in", "br", "ar", "cl", "za", "tr", "il", "ae", "ru"
    )

    /** "de,NL , {us}" -> "de,nl,us"; drops anything that is not a 2-letter code. */
    fun normalize(raw: String?): String =
        parse(raw).joinToString(",")

    fun parse(raw: String?): List<String> =
        (raw ?: "").split(',', ' ', ';', '\n')
            .map { it.trim().trim('{', '}').lowercase(Locale.ROOT) }
            .filter { it.length == 2 && it.all { c -> c in 'a'..'z' } }
            .distinct()

    /** torrc lines for the selection, or empty for Auto. */
    fun torrcLines(raw: String?): List<String> {
        val codes = parse(raw)
        if (codes.isEmpty()) return emptyList()
        return listOf("ExitNodes " + codes.joinToString(",") { "{$it}" }, "StrictNodes 1")
    }

    /** Flag emoji for a 2-letter code. */
    fun flag(code: String): String {
        val c = code.uppercase(Locale.ROOT)
        if (c.length != 2) return ""
        return String(Character.toChars(0x1F1E6 + (c[0] - 'A'))) + String(Character.toChars(0x1F1E6 + (c[1] - 'A')))
    }

    /** English country name for a code ("de" -> "Germany"). */
    fun name(code: String): String =
        Locale("", code.uppercase(Locale.ROOT)).getDisplayCountry(Locale.ENGLISH).ifEmpty { code.uppercase(Locale.ROOT) }

    /** Short label for the editor/profile list: "Auto" or "🇩🇪 Germany, 🇳🇱 Netherlands". */
    fun label(raw: String?): String {
        val codes = parse(raw)
        if (codes.isEmpty()) return "Auto"
        return codes.joinToString(", ") { "${flag(it)} ${name(it)}" }
    }
}
