package com.app.ui

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.text.format.Formatter
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.rememberTransformableState
import androidx.compose.foundation.gestures.transformable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.app.R
import com.app.core.Core
import com.app.core.FileInfo
import com.app.core.FileState
import com.app.core.MxException
import com.app.data.FileProvider
import com.app.data.MAX_FILE
import com.app.data.MAX_VIEW
import com.app.data.Outgoing
import com.app.data.decodeThumbnail
import com.app.data.image
import com.app.data.readFile
import com.app.data.readPhoto
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Lo que Android sabe decodificar sin ayuda de otra app. */
private val VIEWABLE = setOf("image/jpeg", "image/png", "image/webp", "image/gif", "image/heif", "image/heic")

val FileInfo.viewable get() = mime in VIEWABLE && size.toLong() <= MAX_VIEW

/** Botón que elige una foto o un archivo, los muestra y los envía. */
@Composable
fun Attach(core: Core, convId: String, actions: Actions) {
    val context = LocalContext.current
    var menu by remember { mutableStateOf(false) }
    var chosen by remember { mutableStateOf<Outgoing?>(null) }
    val read = { uri: Uri?, how: Context.(Uri) -> Outgoing ->
        if (uri != null) actions.run({ chosen = it }) { context.how(uri) }
    }
    val photo = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { read(it, Context::readPhoto) }
    val file = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { read(it, Context::readFile) }
    val missing = stringResource(R.string.file_no_app)
    fun open(launch: () -> Unit) {
        menu = false
        try {
            launch()
        } catch (_: ActivityNotFoundException) {
            actions.say(missing)
        }
    }
    Box {
        IconButton({ menu = true }, enabled = !actions.busy) {
            Icon(painterResource(R.drawable.ic_attach), stringResource(R.string.attach))
        }
        DropdownMenu(menu, { menu = false }) {
            DropdownMenuItem({ Text(stringResource(R.string.attach_photo)) }, {
                open { photo.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)) }
            })
            DropdownMenuItem({ Text(stringResource(R.string.attach_file)) }, { open { file.launch(arrayOf("*/*")) } })
        }
    }
    chosen?.let { o ->
        SendDialog(o, { chosen = null }) {
            chosen = null
            actions.run { o.send(core, convId) }
        }
    }
}

@Composable
fun SendDialog(o: Outgoing, onDismiss: () -> Unit, onSend: () -> Unit) {
    val context = LocalContext.current
    val tooBig = (o.size ?: 0) > MAX_FILE
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(if (o.clean) R.string.send_photo else R.string.send_file)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                o.preview?.let {
                    Image(it.asImageBitmap(), null, Modifier.fillMaxWidth().heightIn(max = 280.dp).clip(RoundedCornerShape(12.dp)))
                }
                if (!o.clean) Text(listOfNotNull(o.name, o.size?.let { Formatter.formatShortFileSize(context, it) }).joinToString(" · "))
                Text(
                    stringResource(if (tooBig) R.string.file_too_big else if (o.clean) R.string.send_photo_note else R.string.send_file_note),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        },
        confirmButton = { TextButton(onSend, enabled = !tooBig) { Text(stringResource(R.string.send)) } },
        dismissButton = { TextButton(onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}

/** Contenido de la burbuja de un archivo. */
@Composable
fun FileContent(f: FileInfo, ink: Color) {
    val context = LocalContext.current
    val thumb = remember(f.thumbnail?.contentHashCode()) { f.thumbnail?.let(::decodeThumbnail) }
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        if (thumb != null) {
            Image(
                thumb.asImageBitmap(), stringResource(R.string.image_of, f.name),
                Modifier.widthIn(min = 200.dp).heightIn(max = 260.dp).clip(RoundedCornerShape(10.dp)), contentScale = ContentScale.Crop,
            )
        }
        if (thumb == null || !f.viewable) Text(f.name, color = ink)
        val state = when (f.state) {
            FileState.UPLOADING -> if (f.stalled) R.string.file_stalled else R.string.file_uploading
            FileState.REMOTE -> R.string.file_remote
            FileState.DOWNLOADING -> if (f.stalled) R.string.file_stalled else R.string.file_downloading
            FileState.REQUESTED -> R.string.file_requested
            FileState.MISSING -> R.string.file_missing
            FileState.READY -> null
        }
        val size = Formatter.formatShortFileSize(context, f.size.toLong())
        Text(listOfNotNull(size, state?.let { stringResource(it) }).joinToString(" · "), color = ink, style = MaterialTheme.typography.labelMedium)
        if (f.state == FileState.UPLOADING || f.state == FileState.DOWNLOADING) {
            LinearProgressIndicator({ f.progress.toFloat() / 100 }, Modifier.widthIn(max = 200.dp))
        }
    }
}

/** Imagen a pantalla completa. */
@Composable
fun Viewer(core: Core, eventId: String, name: String, onDismiss: () -> Unit) {
    Dialog(onDismiss, DialogProperties(usePlatformDefaultWidth = false)) {
        var image by remember { mutableStateOf<Bitmap?>(null) }
        var failed by remember { mutableStateOf(false) }
        LaunchedEffect(eventId) {
            withContext(Dispatchers.IO) {
                try {
                    core.image(eventId)
                } catch (_: MxException) {
                    null // El aviso de error quedaría detrás de esta ventana.
                }
            }.let { image = it; failed = it == null }
        }
        var zoom by remember { mutableFloatStateOf(1f) }
        var pan by remember { mutableStateOf(Offset.Zero) }
        val gestures = rememberTransformableState { z, p, _ ->
            zoom = (zoom * z).coerceIn(1f, 8f)
            pan = if (zoom == 1f) Offset.Zero else pan + p
        }
        Box(Modifier.fillMaxSize().background(Color.Black), Alignment.Center) {
            val b = image
            when {
                b != null -> Image(
                    b.asImageBitmap(), stringResource(R.string.image_of, name),
                    Modifier.fillMaxSize().transformable(gestures).graphicsLayer(zoom, zoom, translationX = pan.x, translationY = pan.y),
                )
                failed -> Text(stringResource(R.string.image_failed), Modifier.padding(24.dp), Color.White)
                else -> CircularProgressIndicator(color = Color.White)
            }
            TextButton(onDismiss, Modifier.align(Alignment.TopStart).safeDrawingPadding()) {
                Text(stringResource(R.string.back), color = Color.White)
            }
        }
    }
}

/** Entrega el archivo a otra app, solo para leerlo. */
fun Context.hand(action: String, eventId: String, f: FileInfo, title: String) {
    val uri = FileProvider.uri(this, eventId, f.name)
    val i = Intent(action).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    if (action == Intent.ACTION_SEND) i.setType(f.mime).putExtra(Intent.EXTRA_STREAM, uri) else i.setDataAndType(uri, f.mime)
    i.clipData = android.content.ClipData.newRawUri("", uri)
    startActivity(Intent.createChooser(i, title).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION))
}
