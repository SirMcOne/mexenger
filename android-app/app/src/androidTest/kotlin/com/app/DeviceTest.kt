package com.app

import android.content.Intent
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.platform.app.InstrumentationRegistry
import com.app.core.Status
import com.app.core.createCore
import com.app.core.generatePhrase
import com.app.data.DbKey
import com.app.data.Session
import java.io.File
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlinx.coroutines.runBlocking
import org.junit.Rule
import org.junit.Test

/**
 * Lo que la JVM no puede probar: biblioteca nativa, Keystore y arranque reales.
 * Necesita una instalación limpia y un relay accesible en `relay`.
 */
class DeviceTest {
    @get:Rule
    val ui = createAndroidComposeRule<MainActivity>()

    private val relay = InstrumentationRegistry.getArguments().getString("relay", "http://127.0.0.1:8080")

    @Test
    fun identityChatAndKeystore() {
        val app = ui.activity.application as App
        if (app.session.core.value == null) ui.createIdentity(relay)
        assertEquals(Session.State.READY, app.session.state.value)
        val a = app.session.core.value!!
        assertContentEquals(DbKey(app).load(), DbKey(app).load())

        val db = File(app.cacheDir, "peer-${System.nanoTime()}.db").path
        val b = createCore(db, ByteArray(32) { 1 }, "Bruno", "Móvil", relay, null, generatePhrase(), true)
        val invite = runBlocking { b.createInvite() }

        // El enlace abre la pantalla, pero no acepta por sí solo.
        ui.runOnUiThread {
            InstrumentationRegistry.getInstrumentation()
                .callActivityOnNewIntent(ui.activity, Intent(Intent.ACTION_VIEW, android.net.Uri.parse(invite)))
        }
        ui.awaitText("Pega aquí la invitación")
        assertEquals(0, a.conversations().count { it.peerName == "Bruno" && it.usable })
        ui.onNodeWithText("Aceptar").performClick()
        ui.awaitText("Mensaje")
        ui.onNode(hasSetTextAction()).performTextInput("Hola desde Android")
        ui.tap("Enviar")
        ui.waitUntil(WAIT) {
            runBlocking { b.syncOnce() }
            b.conversations().isNotEmpty()
        }
        val conv = b.conversations().single().convId
        b.acceptContact(conv)
        b.sendText(conv, "Recibido")
        runBlocking { b.syncOnce() }
        ui.awaitText("Recibido") // Llega por el WebSocket.
        ui.waitUntil(WAIT) { a.messages(conv, null, 10u).single { it.own }.status == Status.DELIVERED }
        b.close()
    }
}
