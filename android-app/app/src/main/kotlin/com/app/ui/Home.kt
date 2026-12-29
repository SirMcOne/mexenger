package com.app.ui

import android.content.Intent
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.app.App
import com.app.MainActivity
import com.app.R
import com.app.core.ContactState
import com.app.core.Conversation
import com.app.core.Core
import com.app.data.conversationsFlow
import com.app.data.preview
import com.app.labelOf
import com.app.push.Push
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.withContext

private const val LIST = "list"
private const val INVITE = "invite"
private const val ACCEPT = "accept"
private const val GROUP = "group"
private const val SETTINGS = "settings"
private const val DEVICES = "devices"
private const val BACKUP = "backup"

/** Navegación mínima: una pantalla fija o el identificador de una conversación. */
@Composable
fun Home(app: App, core: Core, request: MutableStateFlow<MainActivity.Request?>, revoked: Boolean) {
    var screen by rememberSaveable { mutableStateOf(if (app.session.recovering != null) BACKUP else LIST) }
    var link by rememberSaveable { mutableStateOf("") }
    val pending by request.collectAsStateWithLifecycle()
    LaunchedEffect(pending) {
        when (val r = pending) {
            is MainActivity.Request.Open -> screen = r.convId
            is MainActivity.Request.Invite -> {
                link = r.uri
                screen = ACCEPT // Abrir un enlace nunca acepta por sí solo.
            }
            null -> {}
        }
        request.value = null
    }
    val chats by remember(core) { core.conversationsFlow() }.collectAsStateWithLifecycle(null)
    val back = {
        app.session.recovering = null
        screen = if (screen == DEVICES || screen == BACKUP) SETTINGS else LIST
    }
    BackHandler(screen != LIST, back)
    when (screen) {
        LIST -> Chats(chats, revoked) { screen = it }
        INVITE -> Invite(core, back)
        ACCEPT -> Accept(core, link, back) {
            link = ""
            screen = it
        }
        GROUP -> NewGroup(core, chats.orEmpty(), back) { screen = it }
        SETTINGS -> Settings(app, core, revoked, back) { screen = it }
        BACKUP -> Backup(app.session, core, back)
        DEVICES -> Devices(core, back)
        else -> chats?.find { it.convId == screen }?.let { Chat(app, core, it, chats.orEmpty(), revoked, back) }
    }
}

@Composable
private fun Chats(chats: List<Conversation>?, revoked: Boolean, open: (String) -> Unit) {
    Screen(stringResource(R.string.app_name), rememberActions(), menu = {
        TextButton({ open(SETTINGS) }) { Text(stringResource(R.string.settings)) }
    }, bottom = {
        Column(Modifier.fillMaxWidth().navigationBarsPadding().padding(16.dp)) {
            if (revoked) {
                Text(stringResource(R.string.revoked), color = MaterialTheme.colorScheme.error)
            } else {
                Wide(R.string.invite_new) { open(INVITE) }
                Row(Modifier.fillMaxWidth(), Arrangement.SpaceEvenly) {
                    TextButton({ open(ACCEPT) }) { Text(stringResource(R.string.invite_accept)) }
                    TextButton({ open(GROUP) }) { Text(stringResource(R.string.group_new)) }
                }
            }
        }
    }) { padding ->
        if (chats?.isEmpty() == true) Form(padding) { Text(stringResource(R.string.chats_empty)) }
        LazyColumn(Modifier.fillMaxSize().padding(padding)) {
            items(chats.orEmpty(), { it.convId }) { c ->
                ListItem(
                    headlineContent = { Text(c.peerName, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    supportingContent = { Text(c.summary(), maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    trailingContent = {
                        val n = c.unread.toInt()
                        if (n > 0) Text(pluralStringResource(R.plurals.unread, n, n), color = MaterialTheme.colorScheme.primary)
                    },
                    modifier = Modifier.clickable { open(c.convId) },
                )
                HorizontalDivider()
            }
        }
    }
}

@Composable
private fun Conversation.summary() = when {
    left -> stringResource(R.string.group_left)
    contact == ContactState.REQUESTED -> stringResource(if (isGroup) R.string.group_request else R.string.request)
    contact == ContactState.BLOCKED -> stringResource(R.string.blocked)
    else -> preview.orEmpty()
}

@Composable
private fun Invite(core: Core, back: () -> Unit) {
    val actions = rememberActions()
    val context = LocalContext.current
    Screen(stringResource(R.string.invite_new), actions, back) { padding ->
        Form(padding) {
            Text(stringResource(R.string.invite_text))
            Wide(R.string.invite_share, !actions.busy) {
                actions.run(then = { uri ->
                    val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, uri)
                    context.startActivity(Intent.createChooser(send, null))
                }) { core.createInvite() }
            }
        }
    }
}

@Composable
private fun Accept(core: Core, link: String, back: () -> Unit, open: (String) -> Unit) {
    val actions = rememberActions()
    var text by rememberSaveable(link) { mutableStateOf(link) }
    Screen(stringResource(R.string.invite_accept), actions, back) { padding ->
        Form(padding) {
            OutlinedTextField(
                text, { text = it }, Modifier.fillMaxWidth(), label = { Text(stringResource(R.string.invite_paste)) }, maxLines = 6,
            )
            Wide(R.string.accept, !actions.busy && text.isNotBlank()) { actions.run(open) { core.acceptInvite(text) } }
        }
    }
}

@Composable
private fun Settings(app: App, core: Core, revoked: Boolean, back: () -> Unit, open: (String) -> Unit) {
    val actions = rememberActions()
    val push = app.push
    var mode by remember { mutableStateOf(push.mode) }
    val id by produceState("") { value = withContext(Dispatchers.IO) { core.userId() } }
    val accepted by produceState<Boolean?>(null, mode) {
        while (true) {
            value = withContext(Dispatchers.IO) { core.pushAccepted() }
            delay(2000)
        }
    }
    val select = { m: Push.Mode, d: String? ->
        push.select(m, d)
        mode = m
    }
    Screen(stringResource(R.string.settings), actions, back) { padding ->
        Form(padding) {
            ListItem(
                headlineContent = { Text(stringResource(R.string.devices)) },
                modifier = Modifier.clickable { open(DEVICES) },
            )
            if (!revoked) {
                ListItem(
                    headlineContent = { Text(stringResource(R.string.backup)) },
                    modifier = Modifier.clickable { open(BACKUP) },
                )
            }
            HorizontalDivider()
            Text(stringResource(R.string.push_title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.push_text))
            if (push.fcmAvailable) {
                Option(stringResource(R.string.push_fcm), R.string.push_fcm_note, mode == Push.Mode.FCM) { select(Push.Mode.FCM, null) }
            }
            val current = push.distributor()
            for (d in push.distributors()) {
                Option(stringResource(R.string.push_up, app.labelOf(d)), R.string.push_up_note, mode == Push.Mode.UNIFIEDPUSH && d == current) {
                    select(Push.Mode.UNIFIEDPUSH, d)
                }
            }
            Option(stringResource(R.string.push_none), R.string.push_none_note, mode == Push.Mode.NONE) { select(Push.Mode.NONE, null) }
            if (accepted == false) Text(stringResource(R.string.push_rejected), color = MaterialTheme.colorScheme.error)
            HorizontalDivider()
            Text(stringResource(R.string.your_id), style = MaterialTheme.typography.titleMedium)
            SelectionContainer { Text(id.chunked(4).joinToString(" "), fontFamily = FontFamily.Monospace) }
        }
    }
}

@Composable
internal fun Option(title: String, note: Int, selected: Boolean, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().selectable(selected, role = Role.RadioButton, onClick = onClick).padding(vertical = 8.dp),
        Arrangement.spacedBy(12.dp),
    ) {
        RadioButton(selected, null)
        Column {
            Text(title)
            Text(stringResource(note), style = MaterialTheme.typography.bodySmall)
        }
    }
}
