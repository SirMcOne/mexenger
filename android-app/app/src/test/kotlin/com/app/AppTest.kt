package com.app

import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.startup.InitializationProvider
import com.app.core.createCore
import com.app.core.generatePhrase
import com.app.data.DbKey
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

    @Test
    fun firstConversation() = runBlocking<Unit> {
        ui.createIdentity(relay.url) { shot("1-alta") }
        shot("2-vacio")
        val core = app.session.core.value!!
        val bruno = createCore(File(relay.dir, "b.db").path, ByteArray(32), "Bruno", relay.url, null, generatePhrase(), true)

        // La invitación sale por el selector de Android.
        tap("Invitar a alguien")
        tap("Compartir invitación")
        var uri: String? = null
        ui.waitUntil(15_000) {
            val i = shadowOf(app).nextStartedActivity ?: return@waitUntil false
            @Suppress("DEPRECATION")
            uri = i.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)?.getStringExtra(Intent.EXTRA_TEXT)
            uri != null
        }
        val conv = bruno.acceptInvite(uri!!)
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
