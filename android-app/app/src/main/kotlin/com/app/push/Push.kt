package com.app.push

import android.content.Context
import androidx.core.content.edit
import com.app.App
import com.app.BuildConfig
import com.app.core.PushTarget
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseOptions
import com.google.firebase.messaging.FirebaseMessaging
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import org.unifiedpush.android.connector.FailedReason
import org.unifiedpush.android.connector.PushService
import org.unifiedpush.android.connector.UnifiedPush
import org.unifiedpush.android.connector.data.PushEndpoint
import org.unifiedpush.android.connector.data.PushMessage

/** Elige y registra el canal de avisos. Ninguno transporta contenido. */
class Push(private val app: App) {
    enum class Mode { FCM, UNIFIEDPUSH, NONE }

    private val prefs = app.getSharedPreferences("push", Context.MODE_PRIVATE)

    val fcmAvailable = listOf(
        BuildConfig.PUSH_GATEWAY, BuildConfig.FCM_PROJECT, BuildConfig.FCM_APP, BuildConfig.FCM_KEY, BuildConfig.FCM_SENDER,
    ).all { it.isNotEmpty() }

    var mode: Mode
        get() = prefs.getString("mode", null)?.let(Mode::valueOf) ?: if (fcmAvailable) Mode.FCM else Mode.NONE
        private set(m) = prefs.edit { putString("mode", m.name) }

    /** Aplicaciones UnifiedPush instaladas. */
    fun distributors(): List<String> = UnifiedPush.getDistributors(app)

    fun distributor(): String? = UnifiedPush.getSavedDistributor(app)

    fun select(m: Mode, distributor: String? = null) {
        if (mode == Mode.UNIFIEDPUSH && m != Mode.UNIFIEDPUSH) UnifiedPush.unregister(app)
        if (mode == Mode.FCM && m != Mode.FCM && fcmAvailable) {
            firebase()
            FirebaseMessaging.getInstance().deleteToken()
        }
        if (distributor != null) UnifiedPush.saveDistributor(app, distributor)
        mode = m
        refresh()
    }

    /** Al arrancar y al cambiar de modo. Repetirlo no tiene efecto. */
    fun refresh() {
        when (mode) {
            Mode.FCM -> if (fcmAvailable) {
                firebase()
                FirebaseMessaging.getInstance().token.addOnSuccessListener(::onFcmToken)
            }
            Mode.UNIFIEDPUSH -> UnifiedPush.register(app)
            Mode.NONE -> set(PushTarget.None)
        }
    }

    fun onFcmToken(token: String) {
        if (mode == Mode.FCM) set(PushTarget.Gateway(BuildConfig.PUSH_GATEWAY, token))
    }

    fun onEndpoint(url: String) {
        if (mode == Mode.UNIFIEDPUSH) set(PushTarget.UnifiedPush(url))
    }

    fun onEndpointLost() {
        if (mode == Mode.UNIFIEDPUSH) set(PushTarget.None)
    }

    private fun set(target: PushTarget) {
        app.scope.launch(Dispatchers.IO) {
            app.session.core.filterNotNull().first().setPush(target)
            SyncWorker.enqueue(app)
        }
    }

    private fun firebase() {
        if (FirebaseApp.getApps(app).isNotEmpty()) return
        FirebaseApp.initializeApp(app, FirebaseOptions.Builder()
            .setProjectId(BuildConfig.FCM_PROJECT)
            .setApplicationId(BuildConfig.FCM_APP)
            .setApiKey(BuildConfig.FCM_KEY)
            .setGcmSenderId(BuildConfig.FCM_SENDER)
            .build())
    }
}

class FcmService : FirebaseMessagingService() {
    override fun onMessageReceived(message: RemoteMessage) = SyncWorker.enqueue(this)
    override fun onNewToken(token: String) = (application as App).push.onFcmToken(token)
}

class UnifiedPushService : PushService() {
    private val push get() = (application as App).push

    override fun onMessage(message: PushMessage, instance: String) = SyncWorker.enqueue(this)
    override fun onNewEndpoint(endpoint: PushEndpoint, instance: String) = push.onEndpoint(endpoint.url)
    override fun onRegistrationFailed(reason: FailedReason, instance: String) = push.onEndpointLost()
    override fun onUnregistered(instance: String) = push.onEndpointLost()
}
