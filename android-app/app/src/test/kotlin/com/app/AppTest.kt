package com.app

import android.app.Activity
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Shader
import android.net.Uri
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.startup.InitializationProvider
import com.app.core.ContactState
import com.app.core.Core
import com.app.core.DeviceStatus
import com.app.core.FileSource
import com.app.core.FileState
import com.app.core.createCore
import com.app.core.generatePhrase
import com.app.core.NoticeKind
import com.app.core.Storage
import com.app.core.linkCore
import com.app.data.DbKey
import com.app.data.FileProvider
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.io.ByteArrayOutputStream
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
    private fun tap(text: String, inDialog: Boolean = false) {
        if (inDialog) ui.onNode(hasText(text) and hasAnyAncestor(isDialog())).performClick() else ui.tap(text)
    }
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
        until(bruno, alicia) { bruno.messages(conv, null, 10u).any { it.notice?.kind == NoticeKind.DEVICE_ADDED } }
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

    /** La app crea un grupo, lo administra y sale de él. */
    @Test
    fun managesGroup() {
        ui.createIdentity(relay.url)
        val mine = app.session.core.value!!
        val names = listOf("Bruno", "Carla")
        val others = names.map { core(it) }
        val (bruno, carla) = others
        for (c in others) {
            val conv = c.acceptInvite(runBlocking { mine.createInvite() })
            until(c) { mine.conversations().any { it.convId == conv } }
            mine.acceptContact(conv)
        }
        wait("Carla")
        tap("Nuevo grupo")
        ui.type("Nombre del grupo", "Excursión")
        tap("Bruno")
        tap("Carla")
        shot("15-nuevo-grupo")
        ui.onNode(hasText("Crear grupo") and hasClickAction()).performScrollTo().performClick()
        wait("Creaste el grupo")
        until(bruno, carla) { others.all { c -> c.conversations().any { it.peer == null } } }
        val g = bruno.conversations().single { it.peer == null }.convId
        for (c in others) {
            assertEquals(ContactState.REQUESTED, c.conversations().single { it.convId == g }.contact)
            c.acceptContact(g)
        }
        bruno.sendText(g, "¿Quedamos a las nueve?")
        until(bruno, carla) { ui.onAllNodesWithText("¿Quedamos a las nueve?").fetchSemanticsNodes().isNotEmpty() }
        ui.onNode(hasSetTextAction()).performTextInput("Perfecto")
        ui.onNodeWithText("Enviar").performClick()
        until(bruno, carla) { others.all { c -> c.messages(g, null, 10u).any { it.text == "Perfecto" && it.author?.name == "Alicia" } } }
        bruno.markRead(g)
        until(bruno, carla) { ui.onAllNodesWithText("entregado", substring = true).fetchSemanticsNodes().isNotEmpty() }
        shot("16-grupo")
        tap("Perfecto")
        tap("Quién lo ha recibido")
        wait("Bruno")
        wait("leído")
        tap("Cerrar")

        tap("Miembros")
        wait("administra")
        ui.onAllNodesWithText("Gestionar")[0].performClick()
        tap("Nombrar administrador")
        until(bruno, carla) { bruno.groupInfo(g).admin }
        tap("Cambiar el nombre")
        ui.type("Nombre del grupo", "Montaña")
        tap("Guardar")
        until(bruno, carla) { carla.groupInfo(g).title == "Montaña" }
        wait("Montaña")
        shot("17-miembros")
        ui.onAllNodesWithText("Gestionar")[1].performClick()
        tap("Quitar del grupo")
        wait("¿Quitar a «Carla»?")
        tap("Quitar del grupo", inDialog = true)
        until(bruno, carla) { carla.conversations().single { it.convId == g }.left }
        ui.onNodeWithText("Salir del grupo").performScrollTo().performClick()
        tap("Salir del grupo", inDialog = true)
        until(bruno) { bruno.groupInfo(g).members.size == 1 }
        tap("Volver")
        wait("Ya no estás en este grupo")
        shot("18-fuera")
        others.forEach { it.close() }
    }

    /** Alguien añade a la app a un grupo. */
    @Test
    fun invitedToGroup() {
        ui.createIdentity(relay.url)
        val mine = app.session.core.value!!
        val bruno = core("Bruno")
        val conv = bruno.acceptInvite(runBlocking { mine.createInvite() })
        until(bruno) { mine.conversations().isNotEmpty() }
        mine.acceptContact(conv)
        until(bruno) { bruno.conversations().single().usable }
        val g = bruno.createGroup("Vecinos", listOf(mine.userId()))
        bruno.sendText(g, "bienvenida")
        until(bruno) { ui.onAllNodesWithText("Te han añadido a este grupo").fetchSemanticsNodes().isNotEmpty() }
        tap("Vecinos")
        wait("Bruno te añadió")
        shot("19-anadido")
        tap("Aceptar")
        ui.waitUntil(WAIT) { ui.onAllNodes(hasSetTextAction()).fetchSemanticsNodes().isNotEmpty() }
        tap("Miembros")
        wait("administra")
        ui.onNodeWithText("Gestionar").assertDoesNotExist()
        ui.onNodeWithText("Añadir miembros").assertDoesNotExist()
        bruno.close()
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

    /** Una foto y un archivo, en los dos sentidos. */
    @Test
    fun sendsAndReceivesFiles() {
        ui.createIdentity(relay.url)
        val core = app.session.core.value!!
        val bruno = core("Bruno")
        val conv = bruno.acceptInvite(runBlocking { core.createInvite() })
        until(bruno) { core.conversations().isNotEmpty() }
        core.acceptContact(conv)
        until(bruno) { bruno.conversations().single().usable }
        tap("Bruno")

        // Una foto con datos ocultos y girada solo mediante ellos.
        val exif = "Exif\u0000\u0000UBICACION-SECRETA".toByteArray()
        val jpeg = picture(800, 500)
        val photo = File(relay.dir, "IMG_1234.jpg").apply {
            writeBytes(jpeg.copyOf(2) + byteArrayOf(-1, 0xE1.toByte(), 0, (exif.size + 2).toByte()) + exif + jpeg.copyOfRange(2, jpeg.size))
        }
        choose("Foto", photo)
        wait("¿Enviar esta foto?")
        tap("Enviar", inDialog = true)
        until(bruno) { runBlocking { bruno.transferFiles() }; bruno.messages(conv, null, 9u).firstOrNull()?.file?.state == FileState.READY }
        val got = bruno.messages(conv, null, 9u).first()
        val bytes = bruno.openFile(got.eventId).use { it.readAt(0uL, 1u shl 20) }
        assertFalse("SECRETA" in String(bytes, Charsets.ISO_8859_1), "la foto conserva sus metadatos")
        assertFalse("IMG_1234" in got.file!!.name)
        assertEquals(800, BitmapFactory.decodeByteArray(bytes, 0, bytes.size).width)
        assertTrue(got.file!!.thumbnail!!.size <= 16384)

        // Un archivo va sin cambios.
        val doc = File(relay.dir, "acta.pdf").apply { writeBytes(ByteArray(70_000) { it.toByte() }) }
        choose("Archivo", doc)
        wait("Se envía tal cual")
        tap("Enviar", inDialog = true)
        until(bruno) { runBlocking { bruno.transferFiles() }; bruno.messages(conv, null, 9u).firstOrNull()?.file?.let { it.size.toInt() == 70_000 && it.state == FileState.READY } == true }
        val pdf = bruno.messages(conv, null, 9u).first()
        assertContentEquals(doc.readBytes(), bruno.openFile(pdf.eventId).use { it.readAt(0uL, 1u shl 20) })

        // Lo recibido se ve, y se comparte sin dejar una copia en claro.
        send(bruno, conv, "playa.jpg", "image/jpeg", jpeg, thumbnail = picture(160, 100))
        ui.waitUntil(WAIT) { ui.onAllNodesWithContentDescription("Imagen: playa.jpg").fetchSemanticsNodes().isNotEmpty() }
        ui.waitUntil(WAIT) { core.messages(conv, null, 1u).single().file?.state == FileState.READY }
        shot("14-archivos")
        ui.onNodeWithContentDescription("Imagen: playa.jpg").performClick()
        ui.waitUntil(WAIT) { ui.onAllNodesWithContentDescription("Imagen: playa.jpg").fetchSemanticsNodes().size == 2 }
        tap("Volver", inDialog = true)
        val id = core.messages(conv, null, 1u).single().eventId
        val uri = FileProvider.uri(app, id, "playa.jpg")
        assertEquals("image/jpeg", app.contentResolver.getType(uri))
        app.contentResolver.query(uri, null, null, null, null)!!.use {
            it.moveToFirst()
            assertEquals("playa.jpg" to jpeg.size.toLong(), it.getString(0) to it.getLong(1))
        }
        val reader = FileProvider.Reader(core.openFile(id), jpeg.size.toLong())
        val part = ByteArray(1000)
        assertEquals(1000, reader.onRead(500, 1000, part))
        assertContentEquals(jpeg.copyOfRange(500, 1500), part)
        assertEquals(10, reader.onRead(jpeg.size - 10L, 1000, part))
        reader.onRelease()

        // Lo grande espera a que se pida.
        send(bruno, conv, "vídeo.mp4", "video/mp4", ByteArray(11 shl 20), thumbnail = null)
        wait("sin descargar")
        ui.onNodeWithText("sin descargar", substring = true).performClick()
        ui.waitUntil(WAIT) { core.messages(conv, null, 1u).single().file?.state == FileState.READY }

        // Y se puede guardar fuera.
        val copy = File(relay.dir, "copia.mp4")
        ui.onNodeWithText("vídeo.mp4").performClick()
        ui.onNodeWithText("Guardar en…").performClick()
        answer(copy)
        wait("Guardado sin cifrar")
        assertEquals(11L shl 20, copy.length())
        tap("Volver")
        wait("📎 vídeo.mp4")
        bruno.close()
    }

    private fun picture(w: Int, h: Int): ByteArray {
        val b = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
        val sky = LinearGradient(0f, 0f, 0f, h.toFloat(), 0xFF3A7BD5.toInt(), 0xFFFFD29D.toInt(), Shader.TileMode.CLAMP)
        Canvas(b).apply {
            drawPaint(Paint().apply { shader = sky })
            drawCircle(w * .7f, h * .55f, h * .12f, Paint().apply { color = 0xFFFFF3C4.toInt() })
            drawRect(0f, h * .75f, w.toFloat(), h.toFloat(), Paint().apply { color = 0xFF1F5C57.toInt() })
        }
        return ByteArrayOutputStream().also { b.compress(Bitmap.CompressFormat.JPEG, 80, it) }.toByteArray()
    }

    private fun send(from: Core, conv: String, name: String, mime: String, data: ByteArray, thumbnail: ByteArray?) {
        val input = data.inputStream()
        from.sendFile(conv, object : FileSource {
            override fun read(max: UInt) = input.readNBytes(max.toInt())
        }, name, mime, thumbnail)
        runBlocking { from.transferFiles(); from.syncOnce() }
    }

    private fun choose(what: String, f: File) {
        ui.onNodeWithContentDescription("Adjuntar").performClick()
        tap(what)
        answer(f)
    }

    /** Responde como lo haría el selector de Android. */
    private fun answer(f: File) {
        ui.waitForIdle()
        val shadow = shadowOf(ui.activity)
        ui.runOnUiThread {
            // Antes pudo pedirse el permiso de notificaciones.
            val asked = generateSequence { shadow.nextStartedActivityForResult }.last { "PERMISSIONS" !in it.intent.action.orEmpty() }
            shadow.receiveResult(asked.intent, Activity.RESULT_OK, Intent().setData(Uri.fromFile(f)))
        }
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
