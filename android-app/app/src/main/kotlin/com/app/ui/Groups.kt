package com.app.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.app.R
import com.app.core.ContactState
import com.app.core.Conversation
import com.app.core.Core
import com.app.core.Member
import com.app.core.Notice
import com.app.core.NoticeKind
import com.app.core.Person
import com.app.core.Receipt
import com.app.data.groupFlow

val Conversation.isGroup get() = peer == null

private fun List<Conversation>.contacts() = filter { !it.isGroup && it.contact == ContactState.ACCEPTED }

/** Lista de contactos en la que se pueden marcar varios. */
@Composable
private fun Pick(contacts: List<Conversation>, chosen: Set<String>, onChange: (Set<String>) -> Unit) {
    for (c in contacts) {
        val user = c.peer!!
        val on = user in chosen
        Row(
            Modifier.fillMaxWidth().toggleable(on, role = Role.Checkbox) { onChange(if (on) chosen - user else chosen + user) }
                .padding(vertical = 12.dp),
            Arrangement.spacedBy(12.dp), Alignment.CenterVertically,
        ) {
            Checkbox(on, null)
            Text(c.peerName)
        }
    }
}

@Composable
fun NewGroup(core: Core, chats: List<Conversation>, back: () -> Unit, open: (String) -> Unit) {
    val actions = rememberActions()
    var title by rememberSaveable { mutableStateOf("") }
    var chosen by remember { mutableStateOf(emptySet<String>()) }
    val contacts = chats.contacts()
    Screen(stringResource(R.string.group_new), actions, back) { padding ->
        Form(padding) {
            Text(stringResource(if (contacts.isEmpty()) R.string.group_no_contacts else R.string.group_text))
            OutlinedTextField(title, { title = it }, Modifier.fillMaxWidth(), label = { Text(stringResource(R.string.group_name)) }, singleLine = true)
            Pick(contacts, chosen) { chosen = it }
            Wide(R.string.group_create, !actions.busy && title.isNotBlank() && chosen.isNotEmpty()) {
                actions.run(open) { core.createGroup(title.trim(), chosen.toList()) }
            }
        }
    }
}

private sealed interface Ask {
    data object Leave : Ask
    data class Remove(val who: Member) : Ask
}

/** Miembros de un grupo y lo que se puede hacer con ellos. */
@Composable
fun Group(core: Core, conv: Conversation, chats: List<Conversation>, revoked: Boolean, back: () -> Unit) {
    val id = conv.convId
    val actions = rememberActions()
    val info by remember(id) { core.groupFlow(id) }.collectAsStateWithLifecycle(null)
    var adding by rememberSaveable { mutableStateOf(false) }
    var renaming by rememberSaveable { mutableStateOf(false) }
    var ask by remember { mutableStateOf<Ask?>(null) }
    val g = info ?: return
    val inside = !revoked && !conv.left && conv.contact == ContactState.ACCEPTED
    if (adding && inside) {
        AddMembers(core, id, chats.contacts().filter { c -> g.members.none { it.userId == c.peer } }) { adding = false }
        return
    }
    val admin = g.admin && inside
    if (renaming && admin) {
        Rename(core, id, g.title) { renaming = false }
        return
    }
    BackHandler(onBack = back)
    Screen(conv.peerName, actions, back) { padding ->
        Form(padding) {
            if (g.broken && inside) {
                Text(stringResource(R.string.group_broken), color = MaterialTheme.colorScheme.error)
                if (admin) Wide(R.string.group_restart, !actions.busy) { actions.run { core.restartGroup(id) } }
            }
            Text(stringResource(R.string.group_members), style = MaterialTheme.typography.titleMedium)
            Column {
                for (m in g.members) {
                    MemberRow(m, admin && !m.me, { ask = Ask.Remove(m) }) { on -> actions.run { core.setGroupAdmin(id, m.userId, on) } }
                    HorizontalDivider()
                }
            }
            if (admin) {
                Wide(R.string.group_add) { adding = true }
                TextButton({ renaming = true }) { Text(stringResource(R.string.group_rename)) }
            }
            if (inside) {
                TextButton({ ask = Ask.Leave }) { Text(stringResource(R.string.group_leave), color = MaterialTheme.colorScheme.error) }
            }
        }
    }
    when (val a = ask) {
        Ask.Leave -> LeaveGroup(core, id, actions) { ask = null }
        is Ask.Remove -> Confirm(
            stringResource(R.string.group_remove_title, a.who.name), stringResource(R.string.group_remove_text),
            stringResource(R.string.group_remove), { ask = null },
        ) { actions.run { core.removeMember(id, a.who.userId) } }
        null -> {}
    }
}

@Composable
fun LeaveGroup(core: Core, id: String, actions: Actions, onDismiss: () -> Unit) = Confirm(
    stringResource(R.string.group_leave_title), stringResource(R.string.group_leave_text), stringResource(R.string.group_leave), onDismiss,
) { actions.run { core.leaveGroup(id) } }

@Composable
private fun MemberRow(m: Member, manage: Boolean, onRemove: () -> Unit, onAdmin: (Boolean) -> Unit) {
    var menu by remember { mutableStateOf(false) }
    val notes = listOfNotNull(
        R.string.group_you.takeIf { m.me },
        R.string.group_admin.takeIf { m.admin },
        R.string.group_pending.takeIf { m.pending },
        R.string.group_not_contact.takeIf { !m.me && !m.contact },
    ).map { stringResource(it) }
    ListItem(
        headlineContent = { Text(m.name) },
        supportingContent = if (notes.isEmpty()) null else ({ Text(notes.joinToString(" · ")) }),
        trailingContent = if (!manage) null else ({
            Box {
                TextButton({ menu = true }) { Text(stringResource(R.string.group_manage)) }
                DropdownMenu(menu, { menu = false }) {
                    if (!m.pending) {
                        val label = if (m.admin) R.string.group_admin_off else R.string.group_admin_on
                        DropdownMenuItem({ Text(stringResource(label)) }, { menu = false; onAdmin(!m.admin) })
                    }
                    DropdownMenuItem({ Text(stringResource(R.string.group_remove)) }, { menu = false; onRemove() })
                }
            }
        }),
    )
}

@Composable
private fun AddMembers(core: Core, id: String, contacts: List<Conversation>, back: () -> Unit) {
    val actions = rememberActions()
    var chosen by remember { mutableStateOf(emptySet<String>()) }
    BackHandler(onBack = back)
    Screen(stringResource(R.string.group_add), actions, back) { padding ->
        Form(padding) {
            if (contacts.isEmpty()) Text(stringResource(R.string.group_all_in))
            Pick(contacts, chosen) { chosen = it }
            Wide(R.string.group_add_action, !actions.busy && chosen.isNotEmpty()) {
                actions.run<Unit>({ back() }) { core.addMembers(id, chosen.toList()) }
            }
        }
    }
}

@Composable
private fun Rename(core: Core, id: String, old: String, back: () -> Unit) {
    val actions = rememberActions()
    var text by rememberSaveable { mutableStateOf(old) }
    BackHandler(onBack = back)
    Screen(stringResource(R.string.group_rename), actions, back) { padding ->
        Form(padding) {
            OutlinedTextField(text, { text = it }, Modifier.fillMaxWidth(), label = { Text(stringResource(R.string.group_name)) }, singleLine = true)
            Wide(R.string.save, !actions.busy && text.isNotBlank() && text.trim() != old) {
                actions.run<Unit>({ back() }) { core.renameGroup(id, text.trim()) }
            }
        }
    }
}

/** A quién le llegó un mensaje propio. */
@Composable
fun Receipts(core: Core, eventId: String, actions: Actions, onDismiss: () -> Unit) {
    var receipts by remember { mutableStateOf<List<Receipt>?>(null) }
    LaunchedEffect(eventId) { actions.launch({ receipts = it }) { core.messageReceipts(eventId) } }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.message_info)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), Arrangement.spacedBy(8.dp)) {
                if (receipts?.isEmpty() == true) Text(stringResource(R.string.message_info_none))
                for (r in receipts.orEmpty()) {
                    val state = when {
                        r.read -> R.string.status_read
                        r.deliveredAt != null -> R.string.status_delivered
                        else -> R.string.receipt_waiting
                    }
                    Row(Modifier.fillMaxWidth(), Arrangement.spacedBy(12.dp)) {
                        Text(r.person.name, Modifier.weight(1f))
                        Text(stringResource(state), style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        },
        confirmButton = { TextButton(onDismiss) { Text(stringResource(R.string.close)) } },
    )
}

@Composable
fun Notice.text(me: String): String {
    val someone = stringResource(R.string.someone)
    val by = actor?.name ?: someone
    val to = subject?.name ?: someone
    fun Person?.isMe() = this?.userId == me

    /** Según lo haga el usuario, se lo hagan a él o ninguna de las dos. */
    @Composable
    fun phrase(mine: Int, toMe: Int, other: Int) = when {
        actor.isMe() -> stringResource(mine, to)
        subject.isMe() -> stringResource(toMe, by)
        else -> stringResource(other, by, to)
    }
    return when (kind) {
        NoticeKind.DEVICE_ADDED -> stringResource(R.string.notice_added, by)
        NoticeKind.DEVICE_REMOVED -> stringResource(R.string.notice_removed, by)
        NoticeKind.GROUP_CREATED -> if (actor.isMe()) stringResource(R.string.notice_created_you) else stringResource(R.string.notice_created, by)
        NoticeKind.MEMBER_ADDED -> phrase(R.string.notice_member_added_by_you, R.string.notice_member_added_you, R.string.notice_member_added)
        NoticeKind.MEMBER_REMOVED -> phrase(R.string.notice_member_removed_by_you, R.string.notice_member_removed_you, R.string.notice_member_removed)
        NoticeKind.MEMBER_LEFT -> stringResource(R.string.notice_left, by)
        NoticeKind.ADMIN_ADDED -> phrase(R.string.notice_admin_added_by_you, R.string.notice_admin_added_you, R.string.notice_admin_added)
        NoticeKind.ADMIN_REMOVED -> phrase(R.string.notice_admin_removed_by_you, R.string.notice_admin_removed_you, R.string.notice_admin_removed)
        NoticeKind.GROUP_RENAMED ->
            if (actor.isMe()) stringResource(R.string.notice_renamed_you, title.orEmpty()) else stringResource(R.string.notice_renamed, by, title.orEmpty())
        NoticeKind.GROUP_RESTARTED -> if (actor.isMe()) stringResource(R.string.notice_restarted_you) else stringResource(R.string.notice_restarted, by)
    }
}
