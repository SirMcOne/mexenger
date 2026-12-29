package com.app.ui

import android.content.ClipData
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
import com.app.core.Message
import com.app.core.Notice
import com.app.core.Status
import com.app.data.messagesFlow
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.launch

private const val PAGE = 50

private enum class Dialog { VERIFY, BLOCK }

@Composable
fun Chat(app: App, core: Core, conv: Conversation, revoked: Boolean, back: () -> Unit) {
    val id = conv.convId
    val actions = rememberActions()
    var limit by rememberSaveable(id) { mutableIntStateOf(PAGE) }
    val messages by remember(id, limit) { core.messagesFlow(id, limit) }.collectAsStateWithLifecycle(emptyList())
    var draft by rememberSaveable(id) { mutableStateOf("") }
    var editing by rememberSaveable(id) { mutableStateOf<String?>(null) }
    var deleting by remember { mutableStateOf<String?>(null) }
    var dialog by remember { mutableStateOf<Dialog?>(null) }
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
        TextButton({ dialog = Dialog.VERIFY }) {
            Text(stringResource(if (conv.verified) R.string.verified else R.string.verify))
        }
    }, bottom = {
        Column(Modifier.fillMaxWidth().navigationBarsPadding().imePadding().padding(12.dp)) {
            when {
                revoked -> Text(stringResource(R.string.revoked))
                conv.contact == ContactState.REQUESTED -> {
                    Text(stringResource(R.string.request_text, conv.peerName))
                    Row(Modifier.fillMaxWidth(), Arrangement.End) {
                        TextButton({ dialog = Dialog.BLOCK }) { Text(stringResource(R.string.block)) }
                        TextButton({ actions.run { core.acceptContact(id) } }) { Text(stringResource(R.string.accept)) }
                    }
                }
                conv.contact == ContactState.BLOCKED ->
                    TextButton({ actions.run { core.acceptContact(id) } }) { Text(stringResource(R.string.unblock)) }
                conv.rejoining -> Text(stringResource(R.string.rejoining, conv.peerName))
                !conv.usable -> Text(stringResource(R.string.unusable))
                else -> Composer(draft, { draft = it }, editing != null, !actions.busy, { editing = null; draft = "" }) {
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
                    val text = if (notice == Notice.DEVICE_ADDED) R.string.notice_added else R.string.notice_removed
                    Text(
                        stringResource(text, conv.peerName), Modifier.fillMaxWidth().padding(8.dp), textAlign = TextAlign.Center,
                        style = MaterialTheme.typography.bodySmall,
                    )
                } else Bubble(m, accepted && !revoked,
                    onEdit = { editing = m.eventId; draft = m.text.orEmpty() },
                    onDelete = { deleting = m.eventId },
                    onResend = { actions.run { core.resend(m.eventId) } })
            }
        }
    }

    deleting?.let { target ->
        Confirm(stringResource(R.string.delete), stringResource(R.string.delete_note), stringResource(R.string.delete), { deleting = null }) {
            actions.run { core.deleteMessage(id, target) }
        }
    }
    when (dialog) {
        Dialog.BLOCK -> Confirm(stringResource(R.string.block), stringResource(R.string.block_note), stringResource(R.string.block), { dialog = null }) {
            actions.run { core.blockContact(id) }
        }
        Dialog.VERIFY -> Verify(core, conv, actions, { dialog = null }) { dialog = Dialog.BLOCK }
        null -> {}
    }
}

@Composable
private fun Composer(
    text: String, onChange: (String) -> Unit, editing: Boolean, enabled: Boolean, onCancel: () -> Unit, onSend: () -> Unit,
) {
    if (editing) TextButton(onCancel) { Text(stringResource(R.string.cancel)) }
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(text, onChange, Modifier.weight(1f), placeholder = { Text(stringResource(R.string.message_hint)) }, maxLines = 6)
        TextButton(onSend, enabled = enabled && text.isNotBlank()) {
            Text(stringResource(if (editing) R.string.save else R.string.send))
        }
    }
}

@Composable
private fun Bubble(m: Message, accepted: Boolean, onEdit: () -> Unit, onDelete: () -> Unit, onResend: () -> Unit) {
    var menu by remember { mutableStateOf(false) }
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()
    val colors = MaterialTheme.colorScheme
    val text = m.text
    val ink = if (m.own) colors.onPrimaryContainer else colors.onSurface
    Box(Modifier.fillMaxWidth(), if (m.own) Alignment.CenterEnd else Alignment.CenterStart) {
        Column(
            Modifier.widthIn(max = 320.dp).clip(RoundedCornerShape(16.dp))
                .background(if (m.own) colors.primaryContainer else colors.surfaceContainerHigh)
                .combinedClickable(enabled = text != null, onLongClick = { menu = true }) { menu = true }
                .padding(12.dp, 8.dp),
        ) {
            if (text != null) Text(text, color = ink) else Text(stringResource(R.string.deleted), color = ink, fontStyle = FontStyle.Italic)
            Text(m.footer(), style = MaterialTheme.typography.labelSmall, color = ink)
            DropdownMenu(menu, { menu = false }) {
                @Composable
                fun entry(label: Int, action: () -> Unit) =
                    DropdownMenuItem({ Text(stringResource(label)) }, { menu = false; action() })
                entry(R.string.copy) {
                    scope.launch { clipboard.setClipEntry(ClipEntry(ClipData.newPlainText("", text))) }
                }
                if (m.own && accepted) {
                    if (m.status == Status.EXPIRED) entry(R.string.resend, onResend)
                    entry(R.string.edit, onEdit)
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
