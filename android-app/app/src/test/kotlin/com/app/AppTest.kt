package com.app

import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.startup.InitializationProvider
import com.app.core.Core
import com.app.core.DeviceStatus
import com.app.core.createCore
import com.app.core.generatePhrase
import com.app.core.Notice
import com.app.core.Storage
import com.app.core.linkCore
import com.app.data.DbKey
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.io.File
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.runBlocking
import org.junit.Rule
import org.junit.Test
import org.junit.rules.ExternalResource
import org.junit.rules.RuleChain
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** La app completa, con su núcleo nativo y un relay real. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "es-w400dp-h800dp-xhdpi")
class AppTest {
    private val ui = createAndroidComposeRule<MainActivity>()
    private lateinit var relay: TestRelay

    @get:Rule
    val rules: RuleChain = RuleChain.outerRule(object : ExternalResource() {
        override fun before() {
            FakeKeystore.install()
            relay = TestRelay()
            // Android lo ejecuta al arrancar el proceso; Robolectric, no.
            Robolectric.setupContentProvider(InitializationProvider::class.java)
        }
        override fun after() = relay.close()
    }).around(ui)

    private val app get() = ui.activity.application as App

    private fun wait(text: String) = ui.awaitText(text)
    private fun tap(text: String) = ui.tap(text)
    private fun shot(name: String) {
        ui.waitForIdle()
        val f = File(System.getProperty("mx.shots"), "$name.png").apply { parentFile!!.mkdirs() }
        val v = ui.activity.window.decorView
        val b = Bitmap.createBitmap(v.width, v.height, Bitmap.Config.ARGB_8888)
        ui.runOnUiThread { v.draw(Canvas(b)) }
        f.outputStream().use { b.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    /** Texto enviado al selector de Android para compartir. */
    private fun shared(): String {
        var text: String? = null
        ui.waitUntil(15_000) {
            val i = shadowOf(app).nextStartedActivity ?: return@waitUntil false
            @Suppress("DEPRECATION")
            text = i.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)?.getStringExtra(Intent.EXTRA_TEXT)
            text != null
        }
        return text!!
    }

    private fun core(name: String) =
        createCore(File(relay.dir, "$name.db").path, ByteArray(32), name, "Principal", relay.url, null, generatePhrase(), true)

    /** Sincroniza los núcleos de prueba hasta que se cumpla la condición. */
    private fun until(vararg cores: Core, done: () -> Boolean) = ui.waitUntil(WAIT) {
        runBlocking { cores.forEach { it.syncOnce() } }
        done()
    }

    private fun startLink() {
        wait("Nombre de este dispositivo")
        ui.type("Dirección del relay", relay.url)
        ui.onNodeWithText("Mostrar código").performScrollTo().performClick()
        wait("Enviar el código como texto")
    }

    /** La app entra en una cuenta creada en otro dispositivo, y luego la expulsan. */
    @Test
    fun linkedToAnotherDevice() {
        val alicia = core("Alicia")
        val bruno = core("Bruno")
        val conv = bruno.acceptInvite(runBlocking { alicia.createInvite() })
        until(bruno, alicia) { alicia.conversations().isNotEmpty() }
        alicia.acceptContact(conv)

        // Cancelar vuelve al principio y permite empezar otra vez.
        wait("Crea tu identidad")
        ui.onNodeWithText("Ya uso mexenger en otro dispositivo").performScrollTo().performClick()
        repeat(5) {
            startLink()
            ui.onNodeWithText("Cancelar").performScrollTo().performClick()
        }
        startLink()
        shot("6-vincular")
        ui.onNodeWithText("Enviar el código como texto").performScrollTo().performClick()
        val code = shared()
        // El QR que se muestra contiene ese mismo código.
        val v = ui.activity.window.decorView
        val b = Bitmap.createBitmap(v.width, v.height, Bitmap.Config.ARGB_8888)
        ui.onNodeWithText("Cancelar").performScrollTo()
        ui.waitForIdle()
        ui.runOnUiThread { v.draw(Canvas(b)) }
        val px = IntArray(b.width * b.height).also { b.getPixels(it, 0, b.width, 0, 0, b.width, b.height) }
        val image = BinaryBitmap(HybridBinarizer(RGBLuminanceSource(b.width, b.height, px)))
        assertEquals(code, QRCodeReader().decode(image, mapOf(DecodeHintType.TRY_HARDER to true)).text)

        alicia.approveDevice(code)
        until(alicia, bruno) { ui.onAllNodesWithText("Bruno").fetchSemanticsNodes().isNotEmpty() }
        // Bruno solo escribe al dispositivo nuevo desde que sabe de él.
        until(bruno, alicia) { bruno.messages(conv, null, 10u).any { it.notice == Notice.DEVICE_ADDED } }
        bruno.sendText(conv, "a los dos")
        until(bruno) { ui.onAllNodesWithText("a los dos").fetchSemanticsNodes().isNotEmpty() }
        tap("Bruno")
        ui.waitUntil(15_000) { ui.onAllNodes(hasSetTextAction()).fetchSemanticsNodes().isNotEmpty() }
        ui.onNode(hasSetTextAction()).performTextInput("desde el móvil")
        ui.onNodeWithText("Enviar").performClick()
        until(alicia, bruno) { alicia.messages(conv, null, 10u).any { it.own && it.text == "desde el móvil" } }

        // Un dispositivo secundario no administra a los demás.
        tap("Volver")
        tap("Ajustes")
        tap("Dispositivos")
        wait("Solo el dispositivo principal")
        wait("Principal")
        ui.onNodeWithText("Añadir dispositivo").assertDoesNotExist()
        tap("Volver")
        tap("Volver")

        alicia.revokeDevice(alicia.devices().single { !it.thisDevice }.deviceId)
        until(alicia, bruno) { ui.onAllNodesWithText("fue desvinculado", substring = true).fetchSemanticsNodes().isNotEmpty() }
        shot("7-desvinculado")
        wait("Bruno") // Conserva lo que ya tenía.
        ui.onNodeWithText("Invitar a alguien").assertDoesNotExist()
        alicia.close()
        bruno.close()
    }

    /** Se pierde el teléfono: la frase y la copia lo devuelven todo. */
    @Test
    fun recoversFromPhraseAndBackup() = TestDav().use { dav ->
        val phrase = generatePhrase()
        val lost = createCore(File(relay.dir, "a.db").path, ByteArray(32), "Alicia", "Viejo", relay.url, null, phrase, true)
        val bruno = core("Bruno")
        val conv = bruno.acceptInvite(runBlocking { lost.createInvite() })
        until(bruno, lost) { lost.conversations().isNotEmpty() }
        lost.acceptContact(conv)
        bruno.sendText(conv, "nos vemos el jueves")
        until(bruno, lost) { lost.messages(conv, null, 10u).any { it.text == "nos vemos el jueves" } }
        runBlocking {
            lost.setArchive(Storage.WebDav(dav.url, "ana", "clave"), null)
            lost.archiveNow()
        }
        lost.close()

        wait("Crea tu identidad")
        ui.type("Nombre que verán tus contactos", "Alicia")
        ui.type("Dirección del relay", relay.url)
        ui.onNodeWithText("Ya tengo una frase de recuperación").performScrollTo().performClick()
        ui.type("Frase de 24 palabras", phrase)
        ui.onNode(hasText("Recuperar") and hasClickAction()).performScrollTo().performClick()

        // La copia se pide enseguida y no hay que repetir la frase.
        wait("Indica dónde guardabas")
        ui.type("Dirección de la carpeta", dav.url)
        ui.type("Usuario", "ana")
        ui.type("Contraseña", "mal")
        ui.onNodeWithText("Comprobar y activar").performScrollTo().performClick()
        wait("rechazó las credenciales")
        ui.type("Contraseña", "clave")
        shot("10-recuperar")
        ui.onNodeWithText("Comprobar y activar").performScrollTo().performClick()
        wait("Todo está guardado.")
        shot("11-copia")
        tap("Volver")
        tap("Volver")
        wait("nos vemos el jueves")
        tap("Bruno")
        wait("Esperando a que Bruno")
        shot("12-esperando")

        // Bruno se conecta y la conversación continúa sin otra invitación.
        until(bruno) { ui.onAllNodes(hasSetTextAction()).fetchSemanticsNodes().isNotEmpty() }
        ui.onNode(hasSetTextAction()).performTextInput("he vuelto")
        ui.onNodeWithText("Enviar").performClick()
        until(bruno) { bruno.messages(conv, null, 10u).any { it.text == "he vuelto" } }
        bruno.close()
    }

    /** La app, como dispositivo principal, añade otro y lo quita. */
    @Test
    fun managesDevices() {
        ui.createIdentity(relay.url)
        val portatil = linkCore(File(relay.dir, "p.db").path, ByteArray(32), "Portátil", relay.url, null, true)
        val code = runBlocking { portatil.linkUri() }
        tap("Ajustes")
        tap("Dispositivos")
        wait("Este dispositivo")
        tap("Añadir dispositivo")
        ui.type("O pega aquí el código", code)
        ui.onNodeWithText("Continuar").performScrollTo().performClick()
        wait("¿Añadir «Portátil»?")
        shot("8-confirmar")
        assertEquals(DeviceStatus.LINKING, portatil.status())
        ui.onNode(hasText("Añadir dispositivo") and hasClickAction() and hasAnyAncestor(isDialog())).performClick()
        until(portatil) { portatil.status() == DeviceStatus.READY && portatil.devices().size == 2 && portatil.devices().all { it.synced } }
        wait("Portátil")
        ui.waitUntil(15_000) { ui.onAllNodesWithText("Terminando el alta…").fetchSemanticsNodes().isEmpty() }
        shot("9-dispositivos")

        tap("Quitar")
        wait("¿Quitar «Portátil»?")
        ui.onNode(hasText("Quitar") and hasAnyAncestor(isDialog())).performClick()
        until(portatil) { portatil.status() == DeviceStatus.REVOKED }
        ui.waitUntil(15_000) { ui.onAllNodesWithText("Portátil").fetchSemanticsNodes().isEmpty() }
        portatil.close()
    }

    @Test
    fun firstConversation() = runBlocking<Unit> {
        ui.createIdentity(relay.url) { shot("1-alta") }
        shot("2-vacio")
        val core = app.session.core.value!!
        val bruno = createCore(File(relay.dir, "b.db").path, ByteArray(32), "Bruno", "Móvil", relay.url, null, generatePhrase(), true)

        // La invitación sale por el selector de Android.
        tap("Invitar a alguien")
        tap("Compartir invitación")
        val conv = bruno.acceptInvite(shared())
        bruno.sendText(conv, "¡Hola! ¿Te llega esto?")
        bruno.syncOnce()

        // Con la app abierta llega por la conexión en vivo.
        tap("Volver")
        wait("Bruno")
        wait("Solicitud")
        shot("3-solicitud")
        tap("Bruno")
        wait("quiere hablar contigo")
        tap("Aceptar")
        ui.waitUntil(15_000) { ui.onAllNodes(hasSetTextAction()).fetchSemanticsNodes().isNotEmpty() }
        ui.onNode(hasSetTextAction()).performTextInput("Sí, perfecto")
        ui.onNodeWithText("Enviar").performClick()
        ui.waitUntil(15_000) {
            runBlocking { bruno.syncOnce() }
            bruno.messages(conv, null, 10u).any { it.text == "Sí, perfecto" }
        }
        bruno.markRead(conv)
        runBlocking { bruno.syncOnce() }
        wait("leído")
        shot("4-chat")
        assertEquals(0u, core.conversations().single().unread)

        // Fuera del chat, un mensaje nuevo genera una notificación sin contenido público.
        tap("Volver")
        shadowOf(app).grantPermissions(android.Manifest.permission.POST_NOTIFICATIONS)
        bruno.sendText(conv, "texto privado")
        bruno.syncOnce()
        val nm = app.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        ui.waitUntil(15_000) { nm.activeNotifications.any { it.tag == conv } }
        val n = nm.activeNotifications.single { it.tag == conv }.notification
        assertEquals("texto privado", n.extras.getCharSequence("android.text").toString())
        assertFalse("texto privado" in n.publicVersion.extras.toString())
        assertFalse("Bruno" in n.publicVersion.extras.toString())

        // Abrirla lleva al chat, lo marca como leído y la retira.
        ui.activityRule.scenario.onActivity {
            androidx.test.platform.app.InstrumentationRegistry.getInstrumentation()
                .callActivityOnNewIntent(it, Intent(MainActivity.OPEN).putExtra(MainActivity.CONV, conv))
        }
        ui.waitUntil(15_000) { nm.activeNotifications.none { it.tag == conv } }
        ui.waitUntil(15_000) { core.conversations().single().unread == 0u }

        tap("Volver")
        tap("Ajustes")
        wait("Sin avisos")
        shot("5-ajustes")
        bruno.close()
    }

    @Test
    fun databaseKeySurvivesAndIsNeverReplaced() {
        val ctx: Context = ui.activity
        val k = DbKey(ctx)
        val first = k.create()
        assertContentEquals(first, DbKey(ctx).load())
        assertFalse(File(ctx.noBackupFilesDir, "db.key").readBytes().toList().windowed(32).any { it == first.toList() })
        k.setAside(".old")
        val second = k.create()
        assertFalse(first.contentEquals(second))
        // La base apartada sigue teniendo su clave.
        File(ctx.noBackupFilesDir, "db.key.old").copyTo(File(ctx.noBackupFilesDir, "db.key"), overwrite = true)
        assertContentEquals(first, k.load())
    }
}
