package com.app.data

import android.content.Context
import android.os.Build
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.app.BuildConfig
import com.app.core.ArchiveStatus
import com.app.core.Change
import com.app.core.Conversation
import com.app.core.Core
import com.app.core.Device
import com.app.core.DeviceStatus
import com.app.core.Message
import com.app.core.GroupInfo
import com.app.core.MxException
import com.app.core.createCore
import com.app.core.linkCore
import com.app.core.openCore
import java.io.File
import java.io.IOException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Abre el núcleo y ofrece su contenido como flujos. */
class Session(context: Context, private val scope: CoroutineScope) {
    enum class State {
        LOADING, NEW,
        /** Espera a que otro dispositivo lo apruebe. */
        LINKING,
        READY,
        /** Otro dispositivo lo quitó: solo lectura. */
        REVOKED,
        UNREADABLE,
    }

    private val key = DbKey(context)
    private val db = File(context.noBackupFilesDir, "mx.db")
    private val _state = MutableStateFlow(State.LOADING)
    private val _core = MutableStateFlow<Core?>(null)
    private var watcher: Job? = null
    /**
     * Frase recién escrita para recuperar la cuenta, por si hay que abrir con
     * ella la copia de seguridad. Solo en memoria.
     */
    var recovering: String? by mutableStateOf(null)

    val state: StateFlow<State> = _state.asStateFlow()
    val core: StateFlow<Core?> = _core.asStateFlow()

    init {
        scope.launch(Dispatchers.IO) { open() }
    }

    private fun open() {
        if (!db.exists()) {
            _state.value = State.NEW
            return
        }
        try {
            val k = key.load()
            try {
                ready(openCore(db.path, k, BuildConfig.DEBUG))
            } finally {
                k.fill(0)
            }
        } catch (_: MxException.NotFound) {
            _state.value = State.NEW // El alta se interrumpió antes de terminar.
        } catch (_: Exception) {
            _state.value = State.UNREADABLE // Nunca se borra nada por su cuenta.
        }
    }

    private fun ready(c: Core) {
        _core.value = c
        _state.value = stateOf(c)
        // El alta y la revocación llegan por la red.
        watcher = scope.launch(Dispatchers.IO) {
            c.changes().use { ch ->
                while (true) {
                    _state.value = stateOf(c)
                    do {
                        val e = ch.next() ?: return@launch
                    } while (e !is Change.Devices && e !is Change.All)
                }
            }
        }
    }

    private fun stateOf(c: Core) = when (c.status()) {
        DeviceStatus.LINKING -> State.LINKING
        DeviceStatus.READY -> State.READY
        DeviceStatus.REVOKED -> State.REVOKED
    }

    private inline fun withKey(block: (ByteArray) -> Unit) {
        val k = if (db.exists() && key.exists) key.load() else key.create()
        try {
            block(k)
        } finally {
            k.fill(0)
        }
    }

    suspend fun create(
        phrase: String, name: String, relay: String, accessCode: String?, restored: Boolean = false,
    ) = withContext(Dispatchers.IO) {
        withKey {
            val c = createCore(db.path, it, name, Build.MODEL.ifEmpty { "Android" }, relay, accessCode, phrase, BuildConfig.DEBUG)
            if (restored) recovering = phrase
            ready(c)
        }
    }

    /** Se une a una identidad que ya existe en otro dispositivo. */
    suspend fun link(deviceName: String, relay: String, accessCode: String?) = withContext(Dispatchers.IO) {
        withKey { ready(linkCore(db.path, it, deviceName, relay, accessCode, BuildConfig.DEBUG)) }
    }

    /**
     * Abandona un alta sin aprobar. La base aún no contiene ningún mensaje.
     * No se puede interrumpir: la pantalla que lo pide desaparece al empezar.
     */
    suspend fun cancelLink() = withContext(NonCancellable + Dispatchers.IO) {
        val c = _core.value ?: return@withContext
        if (c.status() != DeviceStatus.LINKING) return@withContext
        _core.value = null // Detiene la conexión en vivo.
        watcher?.cancelAndJoin()
        c.close()
        // Apartar el archivo antes de que se cierre dañaría la base siguiente.
        repeat(100) {
            try {
                withKey { k ->
                    val again = openCore(db.path, k, BuildConfig.DEBUG)
                    // La aprobación pudo llegar mientras se cerraba.
                    if (again.status() != DeviceStatus.LINKING) return@withContext ready(again)
                    again.close()
                }
                return@withContext setAside()
            } catch (_: MxException.Locked) {
                delay(100)
            }
        }
        _state.value = State.UNREADABLE
    }

    /** Aparta una base ilegible, sin borrarla, para poder empezar otra. */
    suspend fun setAside() = withContext(Dispatchers.IO) {
        val suffix = ".old-" + System.currentTimeMillis()
        for (s in listOf(".media", "-wal", "-shm", "")) {
            val f = File(db.path + s)
            if (f.exists() && !f.renameTo(File(db.path + suffix + s))) throw IOException("no se pudo apartar la base")
        }
        key.setAside(suffix)
        _state.value = State.NEW
    }
}

/** Vuelve a leer cada vez que cambia algo que cumple [relevant]. */
private fun <T> Core.observe(relevant: (Change) -> Boolean, read: () -> T): Flow<T> = flow {
    changes().use { ch ->
        while (true) {
            emit(read())
            do {
                val c = ch.next() ?: return@flow
            } while (c !is Change.All && !relevant(c))
        }
    }
}.conflate().flowOn(Dispatchers.IO)

fun Core.conversationsFlow(): Flow<List<Conversation>> = observe({ true }) { conversations() }

fun Core.archiveFlow(): Flow<ArchiveStatus> = observe({ it is Change.Archive }) { archiveStatus() }

fun Core.devicesFlow(): Flow<List<Device>> = observe({ it is Change.Devices }) { devices() }

fun Core.groupFlow(convId: String): Flow<GroupInfo> = observe({ it is Change.Conversations }) { groupInfo(convId) }

/** Los [limit] mensajes más recientes, del más nuevo al más antiguo. */
fun Core.messagesFlow(convId: String, limit: Int): Flow<List<Message>> =
    observe({ it is Change.Messages && it.convId == convId }) { messages(convId, null, limit.toUInt()) }
