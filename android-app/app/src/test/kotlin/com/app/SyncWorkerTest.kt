package com.app

import android.Manifest
import android.app.NotificationManager
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.work.ListenableWorker.Result
import androidx.work.testing.TestListenableWorkerBuilder
import com.app.core.createCore
import com.app.core.generatePhrase
import com.app.data.Session
import com.app.push.SyncWorker
import java.io.File
import kotlin.test.assertEquals
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/** Lo que ocurre cuando un aviso despierta la app sin interfaz. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class SyncWorkerTest {
    private val app: App = ApplicationProvider.getApplicationContext()

    @Before
    fun setUp() {
        FakeKeystore.install()
        shadowOf(app).grantPermissions(Manifest.permission.POST_NOTIFICATIONS)
    }

    private fun work() = runBlocking { TestListenableWorkerBuilder<SyncWorker>(app).build().doWork() }

    @Test
    fun withoutIdentity() = assertEquals(Result.success(), work())

    @Test
    fun notifiesAndRetries() = runBlocking {
        val relay = TestRelay()
        app.session.state.first { it == Session.State.NEW }
        app.session.create(generatePhrase(), "Alicia", relay.url, null)
        val a = app.session.core.value!!
        val b = createCore(File(relay.dir, "b.db").path, ByteArray(32), "Bruno", "Móvil", relay.url, null, generatePhrase(), true)
        val conv = b.acceptInvite(a.createInvite())
        b.sendText(conv, "contenido de un desconocido")
        b.syncOnce()

        assertEquals(Result.success(), work())
        val nm = app.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val text = nm.activeNotifications.single { it.tag == conv }.notification.extras.getCharSequence("android.text")
        assertEquals("Quiere hablar contigo", text.toString(), "una solicitud no muestra su contenido")

        a.acceptContact(conv)
        relay.close()
        assertEquals(Result.retry(), work())
        b.close()
    }
}
