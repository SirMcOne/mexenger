package com.app

import java.net.ServerSocket
import java.net.Socket
import java.util.Base64
import java.util.concurrent.ConcurrentSkipListMap
import kotlin.concurrent.thread

/** WebDAV mínimo en memoria, para el usuario `ana` con contraseña `clave`. */
class TestDav : AutoCloseable {
    private val server = ServerSocket(0)
    private val files = ConcurrentSkipListMap<String, ByteArray>()
    val url = "http://127.0.0.1:${server.localPort}/copia"

    init {
        thread(isDaemon = true) {
            while (true) {
                val s = runCatching { server.accept() }.getOrNull() ?: break
                thread(isDaemon = true) { runCatching { s.use(::serve) } }
            }
        }
    }

    private fun serve(s: Socket) {
        val input = s.getInputStream().buffered()
        fun line() = buildString { while (true) { val c = input.read(); if (c < 0 || c == '\n'.code) break; if (c != '\r'.code) append(c.toChar()) } }
        val (method, path) = line().split(" ")
        val headers = generateSequence { line().ifEmpty { null } }.associate { it.substringBefore(":").lowercase() to it.substringAfter(":").trim() }
        val body = input.readNBytes(headers["content-length"]?.toInt() ?: 0)
        val auth = "Basic " + Base64.getEncoder().encodeToString("ana:clave".toByteArray())
        val (status, out) = if (headers["authorization"] != auth) 401 to ByteArray(0) else handle(method, path, body)
        s.getOutputStream().run {
            write("HTTP/1.1 $status x\r\nContent-Length: ${out.size}\r\nConnection: close\r\n\r\n".toByteArray())
            write(out)
            flush()
        }
    }

    private fun handle(method: String, path: String, body: ByteArray): Pair<Int, ByteArray> = when (method) {
        "PUT" -> { files[path] = body; 201 to ByteArray(0) }
        "GET" -> files[path]?.let { 200 to it } ?: (404 to ByteArray(0))
        "DELETE" -> (if (files.remove(path) != null) 204 else 404) to ByteArray(0)
        "MKCOL" -> 201 to ByteArray(0)
        "PROPFIND" -> {
            val inside = files.keys.filter { it.startsWith(path) && it != path }.map {
                val rest = it.removePrefix(path)
                path + if ('/' in rest) rest.substringBefore('/') + "/" else rest
            }
            207 to (setOf(path) + inside).joinToString("", "<?xml version=\"1.0\"?><D:multistatus xmlns:D=\"DAV:\">", "</D:multistatus>") {
                val type = if (it.endsWith("/")) "<D:collection/>" else ""
                "<D:response><D:href>$it</D:href><D:propstat><D:prop><D:resourcetype>$type</D:resourcetype>" +
                    "<D:getcontentlength>${files[it]?.size ?: 0}</D:getcontentlength>" +
                    "<D:getlastmodified>Fri, 01 May 2026 22:39:47 GMT</D:getlastmodified></D:prop>" +
                    "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
            }.toByteArray()
        }
        else -> 405 to ByteArray(0)
    }

    override fun close() = server.close()
}
