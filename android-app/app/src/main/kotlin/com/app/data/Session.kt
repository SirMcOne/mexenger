package com.app.data

import android.content.Context
import com.app.BuildConfig
import com.app.core.Change
import com.app.core.Conversation
import com.app.core.Core
import com.app.core.Message
import com.app.core.MxException
import com.app.core.createCore
import com.app.core.openCore
import java.io.File
import java.io.IOException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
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
class Session(context: Context, scope: CoroutineScope) {
    enum class State { LOADING, NEW, READY, UNREADABLE }

    private val key = DbKey(context)
    private val db = File(context.noBackupFilesDir, "mx.db")
    private val _state = MutableStateFlow(State.LOADING)
    private val _core = MutableStateFlow<Core?>(null)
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
        _state.value = State.READY
    }

    suspend fun create(phrase: String, name: String, relay: String, accessCode: String?) = withContext(Dispatchers.IO) {
        val k = if (db.exists() && key.exists) key.load() else key.create()
        try {
            ready(createCore(db.path, k, name, relay, accessCode, phrase, BuildConfig.DEBUG))
        } finally {
            k.fill(0)
        }
    }

    /** Aparta una base ilegible, sin borrarla, para poder empezar otra. */
    suspend fun setAside() = withContext(Dispatchers.IO) {
        val suffix = ".old-" + System.currentTimeMillis()
        for (s in listOf("-wal", "-shm", "")) {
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

/** Los [limit] mensajes más recientes, del más nuevo al más antiguo. */
fun Core.messagesFlow(convId: String, limit: Int): Flow<List<Message>> =
    observe({ it is Change.Messages && it.convId == convId }) { messages(convId, null, limit.toUInt()) }
