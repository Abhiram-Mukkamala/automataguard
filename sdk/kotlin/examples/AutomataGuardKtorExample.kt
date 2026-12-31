package dev.automataguard.example

import dev.automataguard.AutomataGuardClient
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*

/** Optional Ktor 2.x integration; add Ktor server-core to this example's project. */
fun Application.automataGuard() {
    val guard = AutomataGuardClient()

    intercept(ApplicationCallPipeline.Setup) {
        call.response.headers.append("X-AutomataGuard", "enabled")
    }

    routing {
        post("/guard") {
            val input = call.receiveText()
            val output = guard.redactStream(sequenceOf(input))
                .joinToString("") { it.emitted }
            call.respondText(output)
        }
    }
}
