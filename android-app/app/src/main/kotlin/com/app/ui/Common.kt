package com.app.ui

import android.content.res.Resources
import android.os.Build
import android.view.WindowManager
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.app.R
import com.app.core.MxException
import java.io.IOException
import java.security.GeneralSecurityException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun AppTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val colors = when {
        Build.VERSION.SDK_INT >= 31 -> LocalContext.current.let { if (dark) dynamicDarkColorScheme(it) else dynamicLightColorScheme(it) }
        dark -> darkColorScheme(primary = Color(0xFF8AD3CB), secondary = Color(0xFFB1CCC8))
        else -> lightColorScheme(primary = Color(0xFF1F5C57), secondary = Color(0xFF4A6361))
    }
    MaterialTheme(colors, content = content)
}

/** Lanza operaciones del núcleo fuera del hilo de UI y muestra sus errores. */
class Actions(private val scope: CoroutineScope, private val res: Resources, val snackbar: SnackbarHostState) {
    var busy by mutableStateOf(false)
        private set

    /** Una acción a la vez: un doble toque no la repite. */
    fun <T> run(then: (T) -> Unit = {}, block: suspend () -> T) {
        if (busy) return
        busy = true
        snackbar.currentSnackbarData?.dismiss()
        launch(then, block).invokeOnCompletion { busy = false }
    }

    /** Tarea de fondo: ni espera a otras ni las impide. */
    fun <T> launch(then: (T) -> Unit = {}, block: suspend () -> T): Job =
        scope.launch {
            try {
                then(withContext(Dispatchers.IO) { block() })
            } catch (e: MxException) {
                fail(e)
            } catch (e: IOException) {
                fail(e)
            } catch (e: GeneralSecurityException) {
                fail(e)
            }
        }

    fun say(text: String) {
        scope.launch { snackbar.showSnackbar(text) }
    }

    private fun fail(e: Exception) {
        val text = when (e) {
            is MxException.Network -> res.getString(R.string.error_network)
            is MxException.Invalid -> res.getString(R.string.error_invalid, e.what)
            is MxException.Storage -> res.getString(R.string.error_storage, e.what)
            is MxException.Relay -> res.getString(R.string.error_access)
            else -> res.getString(R.string.error_other)
        }
        say(text)
    }
}

@Composable
fun rememberActions(): Actions {
    val scope = rememberCoroutineScope()
    val res = LocalResources.current
    val snackbar = remember { SnackbarHostState() }
    return remember(res) { Actions(scope, res, snackbar) }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun Screen(
    title: String, actions: Actions, onBack: (() -> Unit)? = null, menu: @Composable () -> Unit = {},
    bottom: @Composable () -> Unit = {}, content: @Composable (PaddingValues) -> Unit,
) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(title, maxLines = 1) },
                navigationIcon = { if (onBack != null) TextButton(onBack) { Text(stringResource(R.string.back)) } },
                actions = { menu() },
            )
        },
        bottomBar = bottom,
        snackbarHost = { SnackbarHost(actions.snackbar) },
        content = content,
    )
}

/** Formulario desplazable, de ancho legible también en tabletas. */
@Composable
fun Form(padding: PaddingValues, content: @Composable ColumnScope.() -> Unit) {
    Column(
        Modifier.fillMaxSize().padding(padding).imePadding().verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Column(Modifier.widthIn(max = 560.dp).padding(24.dp), Arrangement.spacedBy(16.dp), content = content)
    }
}

@Composable
fun Confirm(title: String, text: String, action: String, onDismiss: () -> Unit, onConfirm: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = { Text(text) },
        confirmButton = { TextButton({ onDismiss(); onConfirm() }) { Text(action) } },
        dismissButton = { TextButton(onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}

/** Impide capturas mientras el contenido está en pantalla. */
@Composable
fun Secure() {
    val window = LocalActivity.current?.window ?: return
    DisposableEffect(window) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose { window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE) }
    }
}
