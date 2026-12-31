package dev.automataguard

import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse

data class ValidationResult(val valid: Boolean, val normalized: String, val algorithm: String, val reason: String? = null)
data class RedactionChunk(val emitted: String, val heldChars: Int, val dfaStateIdle: Boolean)
// Verhoeff D/P permutations, encoded as digits to keep the SDK compact.
private val D = listOf(
    "0123456789", "1234067895", "2340178956", "3401289567", "4012395678",
    "5987604321", "6598710432", "7659821043", "8765932104", "9876543210",
).map { row -> row.map { it - '0' } }
private val P = listOf(
    "0123456789", "1576283094", "5803796142", "8916043527",
    "9453126870", "4286573901", "2793806415", "7046913258",
).map { row -> row.map { it - '0' } }
private val IBAN_LENGTH = mapOf(
    "AL" to 28, "AD" to 24, "AT" to 20, "AZ" to 28, "BH" to 22, "BE" to 16, "BA" to 20,
    "BR" to 29, "BG" to 22, "CR" to 22, "HR" to 21, "CY" to 28, "CZ" to 24, "DK" to 18,
    "DO" to 28, "EE" to 20, "FO" to 18, "FI" to 18, "FR" to 27, "GE" to 22, "DE" to 22,
    "GI" to 23, "GR" to 27, "GL" to 18, "GT" to 28, "HU" to 28, "IS" to 26, "IE" to 22,
    "IL" to 23, "IT" to 27, "JO" to 30, "KZ" to 20, "KW" to 30, "LV" to 21, "LB" to 28,
    "LI" to 21, "LT" to 20, "LU" to 20, "MK" to 19, "MT" to 31, "MR" to 27, "MU" to 30,
    "MC" to 27, "MD" to 24, "ME" to 22, "NL" to 18, "NO" to 15, "PK" to 24, "PS" to 29,
    "PL" to 28, "PT" to 25, "QA" to 29, "RO" to 24, "SM" to 27, "SA" to 24, "RS" to 22,
    "SK" to 24, "SI" to 19, "ES" to 24, "SE" to 24, "CH" to 21, "TN" to 24, "TR" to 26,
    "AE" to 23, "GB" to 22, "VA" to 22,
)
private val INDIC_VIRAMAS = setOf(0x094d, 0x09cd, 0x0a4d, 0x0acd, 0x0b4d, 0x0bcd, 0x0c4d, 0x0ccd, 0x0d4d)
private val NUMERIC_CANDIDATE = Regex("(?<![A-Za-z0-9])[0-9][0-9 -]{10,45}[0-9](?![A-Za-z0-9])")
private val FORMATTED_CANDIDATE = Regex("(?<![A-Za-z0-9])[A-Z0-9][A-Z0-9 -]{8,45}[A-Z0-9](?![A-Za-z0-9])")
private fun normalize(input: String): String = input.filter { it != ' ' && it != '-' }.uppercase()
private fun validation(valid: Boolean, value: String, algorithm: String, reason: String) =
    ValidationResult(valid, value, algorithm, if (valid) null else reason)
private fun base36(c: Char): Int = when (c) {
    in '0'..'9' -> c.code - '0'.code
    in 'A'..'Z' -> c.code - 'A'.code + 10
    else -> -1
}
private fun verhoeff(value: String): Boolean {
    var checksum = 0
    for (index in value.indices.reversed()) {
        val digit = value[index].code - '0'.code
        if (digit !in 0..9) return false
        checksum = D[checksum][P[(value.lastIndex - index) % 8][digit]]
    }
    return checksum == 0
}
class AutomataGuardClient(private val http: HttpClient = HttpClient.newHttpClient()) {
    fun validateAadhaar(input: String) = verhoeffValidator(input, 12, "Aadhaar format or Verhoeff check digit is invalid")
    fun validateAadhaarVid(input: String) = verhoeffValidator(input, 16, "Aadhaar VID format or Verhoeff check digit is invalid")
    fun validateVid(input: String) = validateAadhaarVid(input)
    private fun verhoeffValidator(input: String, length: Int, reason: String): ValidationResult {
        val value = normalize(input)
        return validation(value.length == length && value[0] != '0' && value[0] != '1' && verhoeff(value), value, "verhoeff", reason)
    }
    fun validateGstin(input: String): ValidationResult {
        val value = normalize(input)
        if (value.length != 15) return validation(false, value, "mod36-gstin", "GSTIN must have 15 characters")
        val state = value.take(2)
        val stateNumber = state.toIntOrNull()
        val stateValid = stateNumber?.let { it in 1..38 } == true || state == "97" || state == "99"
        if (!stateValid || value[5] !in "ABCFGHLJPT" || value.substring(7, 11) == "0000" || value[13] != 'Z') {
            return validation(false, value, "mod36-gstin", "GSTIN structural fields are invalid")
        }
        var factor = 1
        var sum = 0
        for (index in 0 until 14) {
            val digit = base36(value[index])
            if (digit < 0) return validation(false, value, "mod36-gstin", "GSTIN contains an invalid character")
            val product = digit * factor
            sum += product / 36 + product % 36
            factor = if (factor == 1) 2 else 1
        }
        val check = (36 - sum % 36) % 36
        val expected = (if (check < 10) check + 48 else check + 55).toChar()
        return validation(value[14] == expected, value, "mod36-gstin", "GSTIN check digit is invalid")
    }
    fun validateGSTIN(input: String) = validateGstin(input)
    fun validateLuhn(input: String): ValidationResult {
        val value = normalize(input)
        if (value.length !in 13..19) return validation(false, value, "luhn", "Card number must contain 13 to 19 digits")
        var sum = 0
        var double = false
        for (index in value.indices.reversed()) {
            val digit = value[index].code - '0'.code
            if (digit !in 0..9) return validation(false, value, "luhn", "Card number must contain digits only")
            var number = digit
            if (double) {
                number *= 2
                if (number > 9) number -= 9
            }
            sum += number
            double = !double
        }
        return validation(sum % 10 == 0, value, "luhn", "Luhn check digit is invalid")
    }
    fun validateIban(input: String): ValidationResult {
        val value = normalize(input)
        val expectedLength = IBAN_LENGTH[value.take(2)]
        if (expectedLength == null || value.length != expectedLength) {
            return validation(false, value, "mod97-iban", "IBAN country or length is invalid")
        }
        val moved = value.substring(4) + value.take(4)
        var remainder = 0
        for (c in moved) {
            val digits = when (c) {
                in '0'..'9' -> c.toString()
                in 'A'..'Z' -> (c.code - 'A'.code + 10).toString()
                else -> return validation(false, value, "mod97-iban", "IBAN contains invalid characters")
            }
            for (digit in digits) remainder = (remainder * 10 + digit.code - '0'.code) % 97
        }
        return validation(remainder == 1, value, "mod97-iban", "IBAN Mod-97 remainder is not 1")
    }
    fun validateIBAN(input: String) = validateIban(input)
    fun validatePan(input: String): ValidationResult {
        val value = input.trim()
        val valid = value.length == 10 && value.take(5).all { it in 'A'..'Z' } &&
            value.substring(5, 9).all { it in '0'..'9' } && value[9] in 'A'..'Z'
        return validation(valid, value, "pan-structure", "PAN structure is invalid")
    }
    fun validateUsSsn(input: String): ValidationResult {
        val value = normalize(input)
        val digits = value.length == 9 && value.all { it in '0'..'9' }
        val area = value.take(3).toIntOrNull()
        val valid = digits && area != null && area != 0 && area != 666 && area < 900 &&
            value.substring(3, 5) != "00" && value.substring(5) != "0000"
        return validation(valid, value, "ssn-ssa", "SSN allocation rules are violated")
    }
    fun validateSsn(input: String) = validateUsSsn(input)
    /** Preserve ZWNJ/ZWJ only immediately after an Indic virama; strip stray joiners. */
    fun sanitizeContextJ(input: String): String {
        val output = StringBuilder()
        var previous = -1
        for (cp in input.codePoints().toArray()) {
            val joiner = cp == 0x200c || cp == 0x200d
            if (!joiner || previous in INDIC_VIRAMAS) output.appendCodePoint(cp)
            previous = cp
        }
        return output.toString()
    }
    private fun redactValid(text: String): String {
        val numeric = NUMERIC_CANDIDATE.replace(text) { match ->
            val value = match.value
            if (validateAadhaar(value).valid || validateAadhaarVid(value).valid || validateLuhn(value).valid) "[REDACTED]" else value
        }
        return FORMATTED_CANDIDATE.replace(numeric) { match ->
            val value = match.value
            if (validateGstin(value).valid || validateIban(value).valid || validatePan(value).valid) "[REDACTED]" else value
        }
    }
    private fun isCandidatePrefix(value: String): Boolean {
        if (value.isEmpty()) return false
        val formatted = value.all { it.isDigit() || it in 'A'..'Z' || it in " -+." }
        val numeric = value.any { it.isDigit() } && value.all { it.isDigit() || it in " -+." }
        val gstin = value[0].isDigit() && formatted
        val iban = IBAN_LENGTH.keys.any { it.startsWith(value) } ||
            (value.length >= 2 && value.take(2) in IBAN_LENGTH && formatted)
        val pan = value.length <= 5 && value.all { it in 'A'..'Z' }
        return numeric || gstin || iban || pan
    }
    private fun prefixHoldback(text: String): Int {
        for (length in minOf(text.length, 64) downTo 1) {
            if (isCandidatePrefix(text.takeLast(length))) return length
        }
        return 0
    }
    /** Holds only possible candidate prefixes; idle prose is emitted with zero holdback. */
    fun redactStream(chunks: Sequence<String>): Sequence<RedactionChunk> = sequence {
        val pending = StringBuilder()
        for (chunk in chunks) {
            pending.append(chunk)
            val held = prefixHoldback(pending.toString())
            val end = pending.length - held
            val emitted = redactValid(pending.substring(0, end))
            pending.delete(0, end)
            yield(RedactionChunk(emitted, held, held == 0))
        }
        if (pending.length > 0) {
            val emitted = redactValid(pending.toString())
            pending.clear()
            yield(RedactionChunk(emitted, 0, true))
        }
    }
    /** POSTs a JSON body and yields each SSE data payload without logging sensitive content. */
    fun proxyStream(
        endpoint: String,
        path: String = "/api/mock-sse",
        body: String = "{}",
        headers: Map<String, String> = emptyMap(),
    ): Sequence<String> = sequence {
        require(path.startsWith("/api/")) { "path must start with /api/" }
        val request = HttpRequest.newBuilder(URI.create(endpoint.trimEnd('/') + path))
            .header("Accept", "text/event-stream")
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(body))
        headers.forEach { (name, value) -> request.header(name, value) }
        val response = http.send(request.build(), HttpResponse.BodyHandlers.ofInputStream())
        if (response.statusCode() !in 200..299) {
            response.body().close()
            error("AutomataGuard returned HTTP ${response.statusCode()}")
        }
        response.body().bufferedReader().use { reader ->
            val data = StringBuilder()
            while (true) {
                val line = reader.readLine() ?: break
                when {
                    line.isEmpty() && data.isNotEmpty() -> {
                        yield(data.toString())
                        data.clear()
                    }
                    line.startsWith("data:") -> {
                        if (data.isNotEmpty()) data.append('\n')
                        data.append(line.substring(5).removePrefix(" "))
                    }
                }
            }
            if (data.isNotEmpty()) yield(data.toString())
        }
    }
}
