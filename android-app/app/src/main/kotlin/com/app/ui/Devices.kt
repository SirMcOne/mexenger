package com.app.ui

import android.content.Intent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.app.R
import com.app.core.Core
import com.app.core.Device
import com.app.core.MxException
import com.app.data.Session
import com.app.data.devicesFlow
import com.google.zxing.BarcodeFormat
import com.journeyapps.barcodescanner.BarcodeEncoder
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

/** Este dispositivo espera a que otro lo apruebe. */
@Composable
fun Linking(session: Session, core: Core) {
    val actions = rememberActions()
    val context = LocalContext.current
    var uri by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(core) {
        while (true) {
            // Se renueva antes de caducar; sin conexión, se reintenta pronto.
            val fresh = try {
                withContext(Dispatchers.IO) { core.linkUri() }
            } catch (_: MxException) {
                null
            }
            if (fresh != null) uri = fresh
            delay(if (fresh == null) 5_000 else 50 * 60_000L)
        }
    }
    Screen(stringResource(R.string.link_title), actions) { padding ->
        Form(padding) {
            Text(stringResource(R.string.link_steps))
            val code = uri
            if (code == null) {
                Text(stringResource(R.string.link_waiting))
            } else {
                QrCode(code)
                TextButton({
                    val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, code)
                    context.startActivity(Intent.createChooser(send, null))
                }) { Text(stringResource(R.string.link_share)) }
            }
            TextButton({ actions.run { session.cancelLink() } }) { Text(stringResource(R.string.cancel)) }
        }
    }
}

@Composable
private fun QrCode(text: String) {
    // Un píxel por módulo; se amplía al dibujar sin suavizar los bordes.
    val image = remember(text) { BarcodeEncoder().encodeBitmap(text, BarcodeFormat.QR_CODE, 0, 0).asImageBitmap() }
    Image(
        image, stringResource(R.string.link_qr),
        // Siempre sobre blanco: muchos lectores no admiten el código invertido.
        Modifier.fillMaxWidth().widthIn(max = 400.dp).aspectRatio(1f).background(Color.White).padding(8.dp),
        filterQuality = FilterQuality.None,
    )
}

@Composable
fun Devices(core: Core, back: () -> Unit) {
    val actions = rememberActions()
    val devices by remember(core) { core.devicesFlow() }.collectAsStateWithLifecycle(emptyList())
    var admin by remember { mutableStateOf(false) }
    LaunchedEffect(core) { actions.launch({ admin = it }) { core.isAdmin() } }
    var adding by rememberSaveable { mutableStateOf(false) }
    var removing by remember { mutableStateOf<Device?>(null) }
    if (adding) {
        AddDevice(core) { adding = false }
        return
    }
    Screen(stringResource(R.string.devices), actions, back) { padding ->
        Form(padding) {
            Text(stringResource(if (admin) R.string.devices_text else R.string.devices_not_admin))
            for (d in devices) {
                ListItem(
                    headlineContent = { Text(d.name.ifEmpty { stringResource(R.string.device_unnamed) }) },
                    supportingContent = {
                        if (d.thisDevice) Text(stringResource(R.string.device_this))
                        else if (!d.synced) Text(stringResource(R.string.device_pending))
                    },
                    trailingContent = {
                        if (admin && !d.thisDevice) TextButton({ removing = d }) { Text(stringResource(R.string.device_remove)) }
                    },
                )
                HorizontalDivider()
            }
            if (admin) Wide(R.string.device_add) { adding = true }
        }
    }
    removing?.let { d ->
        Confirm(
            stringResource(R.string.device_remove_title, d.name), stringResource(R.string.device_remove_text),
            stringResource(R.string.device_remove), { removing = null },
        ) { actions.run { core.revokeDevice(d.deviceId) } }
    }
}

@Composable
private fun AddDevice(core: Core, back: () -> Unit) {
    val actions = rememberActions()
    var code by remember { mutableStateOf("") }
    var asking by remember { mutableStateOf<String?>(null) }
    val inspect = { text: String ->
        code = text
        actions.run({ asking = it }) { core.inspectLink(text) }
    }
    val scan = rememberLauncherForActivityResult(ScanContract()) { r -> r.contents?.let(inspect) }
    val prompt = stringResource(R.string.device_scan_prompt)
    androidx.activity.compose.BackHandler(onBack = back)
    Screen(stringResource(R.string.device_add), actions, back) { padding ->
        Form(padding) {
            Text(stringResource(R.string.device_add_text))
            Wide(R.string.device_scan, !actions.busy) {
                scan.launch(
                    ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE).setPrompt(prompt).setBeepEnabled(false).setOrientationLocked(false),
                )
            }
            OutlinedTextField(
                code, { code = it }, Modifier.fillMaxWidth(), label = { Text(stringResource(R.string.device_paste)) }, maxLines = 4,
            )
            TextButton({ inspect(code) }, enabled = !actions.busy && code.isNotBlank()) { Text(stringResource(R.string.next)) }
            Text(stringResource(R.string.device_warning), color = MaterialTheme.colorScheme.error)
        }
    }
    asking?.let { name ->
        Confirm(
            stringResource(R.string.device_confirm_title, name), stringResource(R.string.device_confirm_text),
            stringResource(R.string.device_add), { asking = null },
        ) { actions.run<Unit>({ back() }) { core.approveDevice(code) } }
    }
}
