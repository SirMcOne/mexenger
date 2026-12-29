package com.app.push

import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.ForegroundInfo
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.OutOfQuotaPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.app.App
import com.app.core.MxException
import com.app.data.Session
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull

/** Una pasada de sincronización. Se puede interrumpir en cualquier punto. */
class SyncWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val app = applicationContext as App
        app.session.state.first { it != Session.State.LOADING }
        val core = app.session.core.value ?: return Result.success()
        val summary = try {
            withTimeoutOrNull(TIMEOUT) { core.syncOnce() }
        } catch (_: MxException) {
            null
        }
        if (summary != null) app.notifications.show(core, summary.incoming)
        val moved = try {
            withTimeoutOrNull(FILES_TIMEOUT) {
                // Un archivo recién subido aún tiene que anunciarse.
                if (core.transferFiles()) app.notifications.show(core, core.syncOnce().incoming)
                true
            }
        } catch (_: MxException) {
            null
        }
        try {
            // Después de avisar: puede tardar, y lo que falte sigue otro día.
            withTimeoutOrNull(TIMEOUT) { core.archiveIfDue() }
        } catch (_: MxException) {
            // Se reintenta en la próxima pasada.
        }
        return when {
            summary?.incomplete == false && moved != null -> Result.success()
            runAttemptCount < 5 -> Result.retry()
            else -> Result.success() // Sigue la tarea periódica.
        }
    }

    override suspend fun getForegroundInfo() =
        ForegroundInfo(Notifications.SYNC_ID, (applicationContext as App).notifications.syncing())

    companion object {
        private const val TIMEOUT = 60_000L
        /** Android concede 10 minutos en total. */
        private const val FILES_TIMEOUT = 5 * 60_000L
        private val online = Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()

        /** Un aviso nuevo sustituye al trabajo que estuviera en espera. */
        fun enqueue(context: Context) {
            val work = OneTimeWorkRequestBuilder<SyncWorker>()
                .setConstraints(online)
                .setExpedited(OutOfQuotaPolicy.RUN_AS_NON_EXPEDITED_WORK_REQUEST)
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 10, TimeUnit.SECONDS)
                .build()
            WorkManager.getInstance(context).enqueueUniqueWork("sync", ExistingWorkPolicy.REPLACE, work)
        }

        fun schedulePeriodic(context: Context) {
            val work = PeriodicWorkRequestBuilder<SyncWorker>(15, TimeUnit.MINUTES).setConstraints(online).build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork("periodic", ExistingPeriodicWorkPolicy.KEEP, work)
        }
    }
}
