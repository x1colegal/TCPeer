package com.tcppeer.android.protocol

/**
 * Bounded endpoint-dependent TCP mapping (EDM) detection and port prediction.
 * Mirrors `src/tcppeer/edm.py` so sequential NATs (e.g. +1 port per flow) can
 * exchange up to [MAX_PORT_GUESSES] predicted ports during simultaneous open.
 */
object EdmPredictor {
    val PROBE_PORT_OFFSETS: List<Int> = listOf(100, 101, 102)
    const val MAX_PORT_GUESSES: Int = 32

    data class EdmPrediction(
        val samples: List<Int>,
        val predictedPort: Int,
        val guesses: List<Int>,
    )

    fun predictPorts(samples: List<Int>): EdmPrediction? {
        // Deduplicate repeated mapped ports (e.g. two local ports mapping to 5001)
        // so a single delta == 0 never rejects a sequential EDM NAT.
        val ports = samples.filter { it in 1..65535 }.distinct()
        if (ports.size < 3) return null
        val deltas = ports.zipWithNext { left, right -> right - left }
        if (deltas.isEmpty() || deltas.any { it == 0 || kotlin.math.abs(it) > 256 }) return null
        val firstPositive = deltas[0] > 0
        if (deltas.any { (it > 0) != firstPositive }) return null
        val sortedDeltas = deltas.sorted()
        val mid = sortedDeltas.size / 2
        val rawStep = if (sortedDeltas.size % 2 == 1) {
            sortedDeltas[mid]
        } else {
            (sortedDeltas[mid - 1] + sortedDeltas[mid]) / 2
        }
        val inliers = deltas.count { kotlin.math.abs(it - rawStep) <= 2 }
        val step = if (deltas.size == 2) {
            if (kotlin.math.abs(deltas[1] - deltas[0]) > 6) return null
            deltas.minBy { kotlin.math.abs(it) }
        } else {
            if (inliers < (deltas.size / 2 + 1)) return null
            rawStep
        }
        val predicted = ports.last() + step
        if (predicted !in 1..65535) return null
        val direction = if (step > 0) 1 else -1
        val guesses = ArrayList<Int>(MAX_PORT_GUESSES)
        // Tier by offset magnitude across all observed ports (try +1 on every
        // port first, and only move to +2 after all +1 candidates are exhausted).
        // Do not exclude seen ports; callers exclude only the exact target port.
        for (distance in 1..32) {
            val signedOffset = direction * distance
            for (basePort in ports.asReversed()) {
                val candidate = basePort + signedOffset
                if (candidate in 1..65535 && candidate !in guesses) {
                    guesses.add(candidate)
                    if (guesses.size == MAX_PORT_GUESSES) {
                        return EdmPrediction(ports, guesses.first(), guesses)
                    }
                }
            }
        }
        for (distance in 1..32) {
            val candidate = ports.last() + direction * distance
            if (candidate in 1..65535 && candidate !in guesses) {
                guesses.add(candidate)
                if (guesses.size == MAX_PORT_GUESSES) break
            }
        }
        return EdmPrediction(ports, guesses.firstOrNull() ?: predicted, guesses)
    }

    fun parsePortGuesses(value: String?): List<Int> {
        if (value.isNullOrBlank()) return emptyList()
        val guesses = ArrayList<Int>(MAX_PORT_GUESSES)
        for (item in value.split(",")) {
            val port = item.trim().toIntOrNull() ?: continue
            if (port in 1..65535 && port !in guesses) {
                guesses.add(port)
            }
            if (guesses.size == MAX_PORT_GUESSES) break
        }
        return guesses
    }

    fun classifyEndpointMapping(
        publicPortsForSameLocal: List<Int>,
        pool: List<Pair<Int, Int>> = emptyList(),
    ): String {
        val ports = publicPortsForSameLocal.filter { it in 1..65535 }
        if (ports.size >= 2) {
            if (ports.toSet().size == 1) return "EIM"
            val poolSamples = pool.map { it.second }.filter { it in 1..65535 }.sorted()
            return if (predictPorts(poolSamples.ifEmpty { ports }) != null) {
                "EDM-PREDICTABLE"
            } else {
                "EDM-UNPREDICTABLE"
            }
        }
        return classifyMapping(pool)
    }

    fun classifyMapping(pool: List<Pair<Int, Int>>): String {
        val valid = pool.filter { it.first in 1..65535 && it.second in 1..65535 }
        if (valid.size < 2) return "UNKNOWN"
        val preserved = valid.count { it.first == it.second }
        if (preserved >= (valid.size / 2 + 1)) return "EIM"
        val samples = valid.map { it.second }.sorted()
        return if (predictPorts(samples) != null) "EDM-PREDICTABLE" else "EIM-OR-RANDOM"
    }

    fun formatPortGuesses(values: List<Int>): String =
        parsePortGuesses(values.joinToString(",")).joinToString(",")
}

