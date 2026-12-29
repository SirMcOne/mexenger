package com.app

import android.Manifest
import android.content.Intent
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.app.data.Session
import com.app.ui.AppTheme
import com.app.ui.Home
import com.app.ui.Linking
import com.app.ui.Setup
import com.app.ui.Unreadable
import kotlinx.coroutines.flow.MutableStateFlow

class MainActivity : ComponentActivity() {
    /** Lo que pidió una notificación o un enlace, hasta que la UI lo atiende. */
    sealed interface Request {
        data class Open(val convId: String) : Request
        data class Invite(val uri: String) : Request
    }

    private val request = MutableStateFlow<Request?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (savedInstanceState == null) handle(intent)
        val app = application as App
        setContent {
            AppTheme {
                val state by app.session.state.collectAsStateWithLifecycle()
                val core by app.session.core.collectAsStateWithLifecycle()
                when (state) {
                    Session.State.LOADING -> {}
                    Session.State.NEW -> Setup(app.session)
                    Session.State.UNREADABLE -> Unreadable(app.session)
                    Session.State.LINKING -> core?.let { Linking(app.session, it) }
                    Session.State.READY, Session.State.REVOKED -> core?.let {
                        AskNotifications()
                        Home(app, it, request, state == Session.State.REVOKED)
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    private fun handle(i: Intent) {
        request.value = when (i.action) {
            OPEN -> i.getStringExtra(CONV)?.let(Request::Open)
            Intent.ACTION_VIEW -> i.dataString?.let(Request::Invite)
            else -> null
        } ?: return
    }

    @Composable
    private fun AskNotifications() {
        if (Build.VERSION.SDK_INT < 33) return
        val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
        LaunchedEffect(Unit) { ask.launch(Manifest.permission.POST_NOTIFICATIONS) }
    }

    companion object {
        const val OPEN = "com.app.OPEN"
        const val CONV = "conv"
    }
}
