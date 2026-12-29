package com.app.ui

import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.Intent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleStartEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.app.App
import com.app.R
import com.app.core.ContactState
import com.app.core.Conversation
import com.app.core.Core
import com.app.core.FileState
import com.app.core.Message
import com.app.core.Status
import com.app.data.export
import com.app.data.messagesFlow
import java.io.IOException
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val PAGE = 50

private enum class Dialog { VERIFY, BLOCK, LEAVE }
private enum class FileAction { DOWNLOAD, VIEW, OPEN, SAVE, SHARE }

@Composable
fun Chat(app: App, core: Core, conv: Conversation, chats: List<Conversation>, revoked: Boolean, back: () -> Unit) {
    val id = conv.convId
    val group = conv.isGroup
    var details by rememberSaveable(id) { mutableStateOf(false) }
    if (details) {
        Group(core, conv, chats, revoked) { details = false }
        return
    }
    val actions = rememberActions()
    val me by produceState("", core) { value = withContext(Dispatchers.IO) { core.userId() } }
    var receipts by remember { mutableStateOf<String?>(null) }
    var limit by rememberSaveable(id) { mutableIntStateOf(PAGE) }
    val messages by remember(id, limit) { core.messagesFlow(id, limit) }.collectAsStateWithLifecycle(emptyList())
    var draft by rememberSaveable(id) { mutableStateOf("") }
    var editing by rememberSaveable(id) { mutableStateOf<String?>(null) }
    var deleting by remember { mutableStateOf<String?>(null) }
    var dialog by remember { mutableStateOf<Dialog?>(null) }
    var viewing by remember { mutableStateOf<Message?>(null) }
    var opening by remember { mutableStateOf<Message?>(null) }
    var saving by rememberSaveable(id) { mutableStateOf<String?>(null) }
    val context = LocalContext.current
    val saved = stringResource(R.string.file_save_done)
    val noApp = stringResource(R.string.file_no_app)
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val target = saving
        saving = null
        if (uri != null && target != null) actions.run({ actions.say(saved) }) {
            val out = context.contentResolver.openOutputStream(uri, "wt") ?: throw IOException()
            out.use { core.export(target, it) }
        }
    }
    fun external(f: () -> Unit) = try {
        f()
    } catch (_: ActivityNotFoundException) {
        actions.say(noApp)
    }
    val accepted = conv.contact == ContactState.ACCEPTED

    var shown by remember { mutableStateOf(false) }
    LifecycleStartEffect(id) {
        app.notifications.visible = id
        app.notifications.clear(id)
        shown = true
        onStopOrDispose {
            app.notifications.visible = null
            shown = false
        }
    }
    // Solo se marca como leído lo que de verdad está en pantalla.
    val newest = messages.firstOrNull()?.eventId
    LaunchedEffect(newest, shown, accepted, conv.unread) {
        if (shown && accepted && conv.unread > 0u) actions.launch { core.markRead(id) }
    }

    val list = rememberLazyListState()
    val atTop by remember { derivedStateOf { (list.layoutInfo.visibleItemsInfo.lastOrNull()?.index ?: 0) >= list.layoutInfo.totalItemsCount - 5 } }
    LaunchedEffect(atTop, messages.size) { if (atTop && messages.size >= limit) limit += PAGE }
    LaunchedEffect(newest) { if (list.firstVisibleItemIndex <= 1) list.scrollToItem(0) }

    Screen(conv.peerName, actions, back, menu = {
        if (group) TextButton({ details = true }) { Text(stringResource(R.string.group_members)) }
        else TextButton({ dialog = Dialog.VERIFY }) {
            Text(stringResource(if (conv.verified) R.string.verified else R.string.verify))
        }
    }, bottom = {
        Column(Modifier.fillMaxWidth().navigationBarsPadding().imePadding().padding(12.dp)) {
            when {
                revoked -> Text(stringResource(R.string.revoked))
                conv.left -> Text(stringResource(R.string.group_left))
                conv.contact == ContactState.REQUESTED -> {
                    Text(if (group) stringResource(R.string.group_request_text) else stringResource(R.string.request_text, conv.peerName))
                    Row(Modifier.fillMaxWidth(), Arrangement.End) {
                        if (group) TextButton({ dialog = Dialog.LEAVE }) { Text(stringResource(R.string.group_leave)) }
                        else TextButton({ dialog = Dialog.BLOCK }) { Text(stringResource(R.string.block)) }
                        TextButton({ actions.run { core.acceptContact(id) } }) { Text(stringResource(R.string.accept)) }
                    }
                }
                conv.contact == ContactState.BLOCKED ->
                    TextButton({ actions.run { core.acceptContact(id) } }) { Text(stringResource(R.string.unblock)) }
                conv.rejoining && group -> Text(stringResource(R.string.group_rejoining))
                conv.rejoining -> Text(stringResource(R.string.rejoining, conv.peerName))
                !conv.usable -> Text(stringResource(if (group) R.string.group_broken else R.string.unusable))
                else -> Composer(draft, { draft = it }, editing != null, !actions.busy, { editing = null; draft = "" }, { Attach(core, id, actions) }) {
                    val text = draft.trim()
                    val target = editing
                    actions.run<Unit>(then = { draft = ""; editing = null }) {
                        if (target == null) core.sendText(id, text) else core.editMessage(id, target, text)
                    }
                }
            }
        }
    }) { padding ->
        LazyColumn(
            Modifier.fillMaxSize().padding(padding).padding(horizontal = 12.dp), list,
            reverseLayout = true, verticalArrangement = Arrangement.spacedBy(6.dp, Alignment.Bottom),
        ) {
            items(messages, { it.eventId }) { m ->
                val notice = m.notice
                if (notice != null) {
                    Text(
                        notice.text(me), Modifier.fillMaxWidth().padding(8.dp), textAlign = TextAlign.Center,
                        style = MaterialTheme.typography.bodySmall,
                    )
                } else Bubble(m, group, accepted && !revoked && !conv.left,
                    onInfo = { receipts = m.eventId },
                    onEdit = { editing = m.eventId; draft = m.text.orEmpty() },
                    onDelete = { deleting = m.eventId },
                    onResend = { actions.run { core.resend(m.eventId) } },
                    onFile = { what ->
                        when (what) {
                            FileAction.DOWNLOAD -> actions.run { core.downloadFile(m.eventId) }
                            FileAction.VIEW -> viewing = m
                            FileAction.OPEN -> opening = m
                            FileAction.SAVE -> { saving = m.eventId; external { save.launch(m.file!!.name) } }
                            FileAction.SHARE -> external { context.hand(Intent.ACTION_SEND, m.eventId, m.file!!, "") }
                        }
                    })
            }
        }
    }

    viewing?.let { m -> Viewer(core, m.eventId, m.file!!.name) { viewing = null } }
    opening?.let { m ->
        Confirm(stringResource(R.string.file_open_title), stringResource(R.string.file_open_text), stringResource(R.string.file_open), { opening = null }) {
            external { context.hand(Intent.ACTION_VIEW, m.eventId, m.file!!, "") }
        }
    }
    receipts?.let { Receipts(core, it, actions) { receipts = null } }
    deleting?.let { target ->
        Confirm(stringResource(R.string.delete), stringResource(if (group) R.string.group_delete_note else R.string.delete_note), stringResource(R.string.delete), { deleting = null }) {
            actions.run { core.deleteMessage(id, target) }
        }
    }
    when (dialog) {
        Dialog.BLOCK -> Confirm(stringResource(R.string.block), stringResource(R.string.block_note), stringResource(R.string.block), { dialog = null }) {
            actions.run { core.blockContact(id) }
        }
        Dialog.LEAVE -> LeaveGroup(core, id, actions) { dialog = null }
        Dialog.VERIFY -> Verify(core, conv, actions, { dialog = null }) { dialog = Dialog.BLOCK }
        null -> {}
    }
}

@Composable
private fun Composer(
    text: String, onChange: (String) -> Unit, editing: Boolean, enabled: Boolean, onCancel: () -> Unit,
    attach: @Composable () -> Unit, onSend: () -> Unit,
) {
    if (editing) TextButton(onCancel) { Text(stringResource(R.string.cancel)) }
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        if (!editing) attach()
        OutlinedTextField(text, onChange, Modifier.weight(1f), placeholder = { Text(stringResource(R.string.message_hint)) }, maxLines = 6)
        TextButton(onSend, enabled = enabled && text.isNotBlank()) {
            Text(stringResource(if (editing) R.string.save else R.string.send))
        }
    }
}

@Composable
private fun Bubble(
    m: Message, group: Boolean, accepted: Boolean, onInfo: () -> Unit, onEdit: () -> Unit, onDelete: () -> Unit, onResend: () -> Unit,
    onFile: (FileAction) -> Unit,
) {
    var menu by remember { mutableStateOf(false) }
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()
    val colors = MaterialTheme.colorScheme
    val text = m.text
    val file = m.file
    // Tocar un archivo hace lo más habitual; lo demás está en el menú.
    val main = when {
        file?.state == FileState.READY && file.viewable -> FileAction.VIEW
        file?.state == FileState.REMOTE || file?.state == FileState.MISSING -> FileAction.DOWNLOAD.takeIf { accepted }
        else -> null
    }
    val ink = if (m.own) colors.onPrimaryContainer else colors.onSurface
    Box(Modifier.fillMaxWidth(), if (m.own) Alignment.CenterEnd else Alignment.CenterStart) {
        Column(
            Modifier.widthIn(max = 320.dp).clip(RoundedCornerShape(16.dp))
                .background(if (m.own) colors.primaryContainer else colors.surfaceContainerHigh)
                .combinedClickable(enabled = text != null || file != null, onLongClick = { menu = true }) {
                    if (main != null) onFile(main) else menu = true
                }
                .padding(12.dp, 8.dp),
        ) {
            m.author?.takeIf { group }?.let { Text(it.name, color = colors.primary, style = MaterialTheme.typography.labelMedium) }
            if (text != null) Text(text, color = ink) else if (file != null) FileContent(file, ink) else Text(stringResource(R.string.deleted), color = ink, fontStyle = FontStyle.Italic)
            Text(m.footer(), style = MaterialTheme.typography.labelSmall, color = ink)
            DropdownMenu(menu, { menu = false }) {
                @Composable
                fun entry(label: Int, action: () -> Unit) =
                    DropdownMenuItem({ Text(stringResource(label)) }, { menu = false; action() })
                if (file != null) {
                    if (main == FileAction.DOWNLOAD) entry(R.string.file_download) { onFile(main) }
                    if (main == FileAction.VIEW) entry(R.string.file_view) { onFile(main) }
                    if (file.state == FileState.READY) {
                        entry(R.string.file_open) { onFile(FileAction.OPEN) }
                        entry(R.string.file_save) { onFile(FileAction.SAVE) }
                        entry(R.string.file_share) { onFile(FileAction.SHARE) }
                    }
                } else entry(R.string.copy) {
                    scope.launch { clipboard.setClipEntry(ClipEntry(ClipData.newPlainText("", text))) }
                }
                if (m.own && group) entry(R.string.message_info, onInfo)
                if (m.own && accepted) {
                    if (m.status == Status.EXPIRED) entry(R.string.resend, onResend)
                    if (file == null) entry(R.string.edit, onEdit)
                    entry(R.string.delete, onDelete)
                }
            }
        }
    }
}

@Composable
private fun Message.footer(): String {
    val locale = LocalConfiguration.current.locales[0]
    val format = remember(locale) { DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT, locale) }
    val state = when (status) {
        Status.PENDING -> R.string.status_pending
        Status.SENT -> R.string.status_sent
        Status.DELIVERED -> R.string.status_delivered
        Status.READ -> R.string.status_read
        Status.EXPIRED -> R.string.status_expired
        Status.RECEIVED -> null
    }
    return listOfNotNull(
        format.format(Date(at)), if (edited) stringResource(R.string.edited) else null, state?.let { stringResource(it) },
    ).joinToString(" · ")
}

@Composable
private fun Verify(core: Core, conv: Conversation, actions: Actions, onDismiss: () -> Unit, onBlock: () -> Unit) {
    var code by remember { mutableStateOf("") }
    LaunchedEffect(conv.convId) { actions.launch({ code = it }) { core.safetyCode(conv.convId) } }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.verify)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(stringResource(R.string.verify_text))
                val rows = code.split(" ").chunked(3).joinToString("\n") { it.joinToString("  ") }
                Text(rows, style = MaterialTheme.typography.titleMedium, fontFamily = FontFamily.Monospace)
            }
        },
        confirmButton = {
            TextButton({ actions.run({ onDismiss() }) { core.markVerified(conv.convId, !conv.verified) } }, enabled = code.isNotEmpty()) {
                Text(stringResource(if (conv.verified) R.string.verify_undo else R.string.verify_yes))
            }
        },
        dismissButton = {
            if (conv.contact == ContactState.ACCEPTED) TextButton(onBlock) { Text(stringResource(R.string.block)) }
            TextButton(onDismiss) { Text(stringResource(R.string.cancel)) }
        },
    )
}
