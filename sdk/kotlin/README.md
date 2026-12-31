# AutomataGuard Kotlin/JVM SDK

JDK 17+ and the Kotlin standard library only; no third-party runtime or build dependency is required for the core client.

## Shared vector check

From this directory, with `kotlinc` on `PATH`:

```bash
mkdir -p build
kotlinc src/main/kotlin/dev/automataguard/AutomataGuard.kt \
  src/test/kotlin/dev/automataguard/ConformanceTest.kt \
  -include-runtime -d build/conformance.jar
java -jar build/conformance.jar ../../tests/fixtures/eval-40.json
```

The test reads the read-only fixture at runtime, checks every applicable checksum vector, compares whole-input and one-character-chunk redaction, checks RFC 5892 ContextJ handling, and verifies zero holdback for idle prose. Fixture values are not copied into source or docs; do not log raw values.

## Client use

`AutomataGuardClient` exposes local validators, `sanitizeContextJ`, and `redactStream(chunks)`. `RedactionChunk` exposes `emitted`, `heldChars`, and `dfaStateIdle`. The streamer is a prefix-buffering demonstration for checksum-valid candidates, not a replacement for the TypeScript DFA/BPE engine.

`proxyStream(endpoint, path, body, headers)` POSTs to a deployed Worker base URI, defaulting to `/api/mock-sse` (`/api/proxy` is also accepted), and yields SSE `data:` payloads. Supply authentication through caller headers; no credentials are stored here. Response bodies are closed and non-2xx errors expose only the status code.

## Optional Ktor example

`examples/AutomataGuardKtorExample.kt` is outside the core source set. Copy it into a Ktor 2.x service and add that service's Ktor dependencies; it shows an application interceptor and a drop-in `/guard` route. It is not needed for the zero-dependency SDK.
