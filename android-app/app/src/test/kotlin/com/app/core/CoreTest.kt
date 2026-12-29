package com.app.core

import com.app.TestRelay
import java.io.File
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/** El núcleo visto desde Kotlin, contra un relay real en este equipo. */
class CoreTest {
    private val relay = TestRelay()
    private val dir get() = relay.dir
    private val url get() = relay.url

    @AfterTest
    fun stop() = relay.close()

    private fun create(name: String, phrase: String = generatePhrase()) =
        createCore(File(dir, "$name.db").path, ByteArray(32) { 7 }, name, "Móvil", url, null, phrase, true)

    @Test
    fun chat() = runBlocking {
        val phrase = generatePhrase()
        assertEquals(24, phrase.split(" ").size)
        val a = create("Alicia", phrase)
        assertEquals(a.userId(), create("Otro dispositivo", phrase).userId())
        val b = create("Bruno")
        val conv = b.acceptInvite(a.createInvite())
        b.sendText(conv, "hola 👋")
        b.syncOnce()
        assertEquals(conv, a.syncOnce().incoming.single().convId)
        assertEquals(ContactState.REQUESTED, a.conversations().single().contact)
        a.acceptContact(conv)
        assertEquals("hola 👋", a.messages(conv, null, 10u).single().text)

        // En vivo: los cambios llegan y la cancelación termina de verdad.
        val jobs = listOf(a, b).map { c ->
            launch { c.run(object : SyncListener { override fun onSync(summary: SyncSummary) {} }) }
        }
        val changes = b.changes()
        delay(500)
        a.sendText(conv, "en vivo")
        withTimeout(10_000) {
            while (b.messages(conv, null, 10u).none { it.text == "en vivo" }) changes.next()
        }
        withTimeout(5_000) { jobs.forEach { it.cancelAndJoin() } }
        assertEquals(a.safetyCode(conv), b.safetyCode(conv))
        assertNull(a.pushAccepted())
    }

    @Test
    fun errors() {
        val path = File(dir, "x.db").path
        assertFailsWith<MxException.NotFound> { openCore(path, ByteArray(32), true) }
        val c = create("Zoe")
        assertFailsWith<MxException.Locked> { openCore(File(dir, "Zoe.db").path, ByteArray(32) { 7 }, true) }
        assertFailsWith<MxException.Invalid> { c.acceptInvite("https://ejemplo") }
        assertFailsWith<MxException.Invalid> { create("Mal", "una frase cualquiera") }
        assertFailsWith<MxException.Invalid> { c.sendText("no-hex", "x") }
        c.destroy()
        assertFailsWith<MxException.WrongKey> { openCore(File(dir, "Zoe.db").path, ByteArray(32), true) }
        assertTrue(openCore(File(dir, "Zoe.db").path, ByteArray(32) { 7 }, true).conversations().isEmpty())
    }
}
