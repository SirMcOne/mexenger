package com.app

import android.app.Application
import android.content.Context
import android.content.pm.PackageManager
import android.util.Log
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.work.Configuration
import com.app.core.MxException
import com.app.core.SyncListener
import com.app.core.SyncSummary
import com.app.data.Session
import com.app.push.Notifications
import com.app.push.Push
import com.app.push.SyncWorker
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.launch

/** Dueña del único núcleo del proceso: UI, avisos y tareas lo comparten. */
class App : Application(), Configuration.Provider {
    override val workManagerConfiguration = Configuration.Builder().build()

    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    lateinit var session: Session
        private set
    lateinit var notifications: Notifications
        private set
    lateinit var push: Push
        private set

    override fun onCreate() {
        super.onCreate()
        session = Session(this, scope)
        notifications = Notifications(this)
        push = Push(this)
        SyncWorker.schedulePeriodic(this)
        scope.launch {
            session.core.filterNotNull().collect { push.refresh() }
        }
        ProcessLifecycleOwner.get().lifecycle.addObserver(Live())
    }

    /** Conexión permanente solo mientras la app está a la vista. */
    private inner class Live : DefaultLifecycleObserver, SyncListener {
        private var job: Job? = null

        override fun onStart(owner: LifecycleOwner) {
            job = scope.launch {
                // Cambia si se cancela un alta y se empieza otra.
                session.core.collectLatest { core ->
                    while (core != null) {
                        try {
                            core.run(this@Live)
                        } catch (e: MxException) {
                            Log.e("mx", "la conexión en vivo se detuvo: ${e.javaClass.simpleName}")
                        }
                        delay(30_000)
                    }
                }
            }
        }

        override fun onStop(owner: LifecycleOwner) {
            job?.cancel()
            SyncWorker.enqueue(this@App) // Por si quedó algo en cola.
        }

        override fun onSync(summary: SyncSummary) {
            scope.launch { notifications.show(session.core.value ?: return@launch, summary.incoming) }
        }
    }
}

/** Nombre visible de otra aplicación instalada. */
fun Context.labelOf(pkg: String): String = try {
    packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
} catch (_: PackageManager.NameNotFoundException) {
    pkg
}
