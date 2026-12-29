package com.app.push

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.app.MainActivity
import com.app.R
import com.app.core.ContactState
import com.app.core.Core
import com.app.core.Incoming
import com.app.data.preview
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class Notifications(private val context: Context) {
    private val manager = NotificationManagerCompat.from(context)

    /** Conversación en pantalla: sus mensajes no generan notificación. */
    @Volatile
    var visible: String? = null

    init {
        manager.createNotificationChannel(
            NotificationChannel(MESSAGES, context.getString(R.string.channel_messages), NotificationManager.IMPORTANCE_HIGH),
        )
        manager.createNotificationChannel(
            NotificationChannel(SYNC, context.getString(R.string.channel_sync), NotificationManager.IMPORTANCE_MIN),
        )
    }

    suspend fun show(core: Core, incoming: List<Incoming>) = withContext(Dispatchers.IO) {
        val ids = incoming.mapTo(HashSet()) { it.convId }
        ids.remove(visible)
        if (ids.isEmpty() || ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED && android.os.Build.VERSION.SDK_INT >= 33
        ) return@withContext
        for (c in core.conversations()) {
            if (c.convId !in ids || c.contact == ContactState.BLOCKED || c.unread == 0u) continue
            val request = c.contact == ContactState.REQUESTED
            val n = c.unread.toInt()
            val text = when {
                // Lo que escribe un desconocido solo se ve al abrir la solicitud.
                request -> context.getString(if (c.peer == null) R.string.group_request else R.string.new_request)
                n == 1 && c.peer == null -> {
                    val author = core.messages(c.convId, null, 20u).firstOrNull { it.author != null }?.author?.name
                    listOfNotNull(author, c.preview).joinToString(": ")
                }
                n == 1 -> c.preview ?: continue
                else -> context.resources.getQuantityString(R.plurals.new_messages, n, n)
            }
            val hidden = builder().setContentText(context.getString(R.string.new_message)).build()
            manager.notify(c.convId, MESSAGE_ID, builder()
                .setContentTitle(c.peerName)
                .setContentText(text)
                .setStyle(NotificationCompat.BigTextStyle().bigText(text))
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .setPublicVersion(hidden)
                .setContentIntent(open(c.convId))
                .setAutoCancel(true)
                .build())
        }
    }

    fun clear(convId: String) = manager.cancel(convId, MESSAGE_ID)

    /** La exige Android 11 o anterior para el trabajo acelerado. */
    fun syncing(): Notification = NotificationCompat.Builder(context, SYNC)
        .setSmallIcon(R.drawable.ic_message)
        .setContentTitle(context.getString(R.string.channel_sync))
        .setOngoing(true)
        .build()

    private fun builder() = NotificationCompat.Builder(context, MESSAGES)
        .setSmallIcon(R.drawable.ic_message)
        .setColor(context.getColor(R.color.brand))
        .setContentTitle(context.getString(R.string.app_name))
        .setCategory(NotificationCompat.CATEGORY_MESSAGE)
        .setPriority(NotificationCompat.PRIORITY_HIGH)

    private fun open(convId: String): PendingIntent {
        val i = Intent(context, MainActivity::class.java).setAction(MainActivity.OPEN).putExtra(MainActivity.CONV, convId)
        // El hash distingue el PendingIntent de cada conversación.
        return PendingIntent.getActivity(
            context, convId.hashCode(), i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }

    companion object {
        private const val MESSAGES = "messages"
        private const val SYNC = "sync"
        private const val MESSAGE_ID = 1
        const val SYNC_ID = 2
    }
}
