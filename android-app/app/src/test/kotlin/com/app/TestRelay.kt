package com.app

import java.io.File
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files

/** Relay real en este equipo, con sus datos en una carpeta temporal. */
class TestRelay : AutoCloseable {
    val dir: File = Files.createTempDirectory("mx").toFile()
    val url: String
    private val process: Process

    init {
        val port = ServerSocket(0).use { it.localPort }
        val host = "127.0.0.1:$port"
        url = "http://$host"
        process = ProcessBuilder(
            System.getProperty("mx.relay"), "-insecure-no-limits", "-internal", "",
            "-host", host, "-listen", host, "-data", File(dir, "relay").path,
        ).redirectErrorStream(true).redirectOutput(File(dir, "relay.log")).start()
        check((1..100).any {
            runCatching { Socket("127.0.0.1", port).close() }.isSuccess || run { Thread.sleep(50); false }
        }) { "el relay no arrancó" }
    }

    override fun close() {
        process.destroyForcibly().waitFor()
        dir.deleteRecursively()
    }
}
