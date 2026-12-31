package dev.automataguard

import java.io.File

private data class Vector(val id: String, val entityType: String, val input: String, val checksumValid: Boolean)
/** Extract top-level case objects while ignoring braces inside JSON strings. */
private fun caseObjects(json: String): List<String> {
    val result = mutableListOf<String>()
    var depth = 0
    var start = -1
    var quoted = false
    var escaped = false
    for ((index, c) in json.withIndex()) {
        if (quoted) {
            when {
                escaped -> escaped = false
                c == '\\' -> escaped = true
                c == '"' -> quoted = false
            }
            continue
        }
        when (c) {
            '"' -> quoted = true
            '{' -> if (depth++ == 0) start = index
            '}' -> if (--depth == 0) result += json.substring(start, index + 1)
        }
    }
    return result
}
private fun unescape(value: String): String {
    val output = StringBuilder()
    var index = 0
    while (index < value.length) {
        if (value[index] != '\\') {
            output.append(value[index++])
            continue
        }
        when (val escaped = value[++index]) {
            '"', '\\', '/' -> output.append(escaped)
            'b' -> output.append('\b')
            'f' -> output.append('\u000c')
            'n' -> output.append('\n')
            'r' -> output.append('\r')
            't' -> output.append('\t')
            'u' -> {
                output.append(value.substring(index + 1, index + 5).toInt(16).toChar())
                index += 4
            }
            else -> error("Invalid JSON escape")
        }
        index++
    }
    return output.toString()
}
private fun stringField(obj: String, name: String): String {
    val match = Regex("\"$name\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"").find(obj)
        ?: error("Missing fixture field: $name")
    return unescape(match.groupValues[1])
}
private fun booleanField(obj: String, name: String): Boolean =
    Regex("\"$name\"\\s*:\\s*(true|false)").find(obj)!!.groupValues[1].toBoolean()
fun main(args: Array<String>) {
    val fixture = File(args.firstOrNull() ?: "../../tests/fixtures/eval-40.json")
    val client = AutomataGuardClient()
    val vectors = caseObjects(fixture.readText()).map { obj ->
        Vector(stringField(obj, "id"), stringField(obj, "entityType"), stringField(obj, "input"), booleanField(obj, "checksumValid"))
    }
    val validators: Map<String, (String) -> ValidationResult> = mapOf(
        "AADHAAR" to client::validateAadhaar, "AADHAAR_VID" to client::validateAadhaarVid,
        "GSTIN" to client::validateGstin, "PAN" to client::validatePan,
        "CREDIT_CARD" to client::validateLuhn, "IBAN" to client::validateIban,
        "US_SSN" to client::validateUsSsn,
    )
    var checked = 0
    for (vector in vectors) {
        val validate = validators[vector.entityType] ?: continue
        check(validate(vector.input).valid == vector.checksumValid) { "${vector.id}: checksum expectation differs" }
        val whole = client.redactStream(sequenceOf(vector.input)).joinToString("") { it.emitted }
        val split = client.redactStream(vector.input.chunked(1).asSequence()).joinToString("") { it.emitted }
        check(whole == split) { "${vector.id}: chunk split changed output" }
        checked++
    }
    check(checked == vectors.count { it.entityType in validators }) { "No vectors were checked" }
    val byId = vectors.associateBy { it.id }
    val conjunct = byId.getValue("M2-ADV-01")
    val stray = byId.getValue("M2-ADV-02")
    check(client.sanitizeContextJ(conjunct.input) == conjunct.input)
    check(client.sanitizeContextJ(stray.input) == stray.input.filter { it.code != 0x200c })
    val prose = "Here is your summary of the sprint deliverables. "
    val idleChunks = client.redactStream(prose.chunked(5).asSequence()).toList()
    check(idleChunks.all { it.heldChars == 0 && it.dfaStateIdle })
    check(idleChunks.joinToString("") { it.emitted } == prose)
    val valid = vectors.first { it.entityType == "AADHAAR" && it.checksumValid }
    val redacted = client.redactStream(valid.input.chunked(1).asSequence()).joinToString("") { it.emitted }
    check(redacted == "[REDACTED]") { "Split valid candidate was not redacted" }
    println("Conformance OK: $checked checksum vectors; ContextJ and streaming checks passed")
}
