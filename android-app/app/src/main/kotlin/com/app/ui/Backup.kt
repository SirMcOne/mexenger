package com.app.ui

import android.text.format.DateUtils
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.app.R
import com.app.core.ArchiveStatus
import com.app.core.Core
import com.app.core.MxException
import com.app.core.Storage
import com.app.data.Session
import com.app.data.archiveFlow

@Composable
fun Backup(session: Session, core: Core, back: () -> Unit) {
    val actions = rememberActions()
    val status by remember(core) { core.archiveFlow() }.collectAsStateWithLifecycle(null)
    var changing by rememberSaveable { mutableStateOf(false) }
    val leave = { if (changing) changing = false else back() }
    androidx.activity.compose.BackHandler(changing) { changing = false }
    Screen(stringResource(R.string.backup), actions, leave) { padding ->
        Form(padding) {
            val s = status ?: return@Form
            if (s.location == null || changing) StorageForm(session, core, actions) { changing = false }
            else Active(core, s, actions) { changing = true }
        }
    }
}

@Composable
private fun Active(core: Core, s: ArchiveStatus, actions: Actions, change: () -> Unit) {
    val context = LocalContext.current
    var disabling by remember { mutableStateOf(false) }
    Text(s.location.orEmpty(), style = MaterialTheme.typography.titleMedium)
    val failed = s.error
    if (failed != null) {
        Text(stringResource(R.string.backup_failed, failed), color = MaterialTheme.colorScheme.error)
    } else if (s.restoring) {
        CircularProgressIndicator()
        Text(stringResource(R.string.backup_restoring))
    }
    if (s.missing > 0u) {
        Text(pluralStringResource(R.plurals.backup_missing, s.missing.toInt(), s.missing.toInt()), color = MaterialTheme.colorScheme.error)
    }
    s.lastUploadAt?.let {
        val at = DateUtils.formatDateTime(context, it, DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME)
        Text(stringResource(R.string.backup_last, at))
    }
    val n = s.pending.toInt()
    val files = s.pendingFiles.toInt()
    if (n == 0 && files == 0) Text(stringResource(R.string.backup_done))
    if (n > 0) Text(pluralStringResource(R.plurals.backup_pending, n, n))
    if (files > 0) Text(pluralStringResource(R.plurals.backup_files, files, files))
    Text(stringResource(R.string.backup_note), style = MaterialTheme.typography.bodySmall)
    HorizontalDivider()
    Wide(R.string.backup_now, !actions.busy) { actions.run { core.archiveNow() } }
    TextButton(change) { Text(stringResource(R.string.backup_change)) }
    TextButton({ disabling = true }) { Text(stringResource(R.string.backup_off)) }
    if (disabling) {
        Confirm(
            stringResource(R.string.backup_off_title), stringResource(R.string.backup_off_text),
            stringResource(R.string.backup_off), { disabling = false },
        ) { actions.run { core.disableArchive() } }
    }
}

@Composable
private fun StorageForm(session: Session, core: Core, actions: Actions, done: () -> Unit) {
    Secure()
    // Las contraseñas no se guardan en el estado que Android escribe en disco.
    var s3 by rememberSaveable { mutableStateOf(false) }
    var url by rememberSaveable { mutableStateOf("") }
    var user by rememberSaveable { mutableStateOf("") }
    var region by rememberSaveable { mutableStateOf("") }
    var bucket by rememberSaveable { mutableStateOf("") }
    var prefix by rememberSaveable { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var phrase by remember { mutableStateOf("") }
    var asking by remember { mutableStateOf(false) }
    val recovering = session.recovering

    Text(stringResource(if (recovering != null) R.string.backup_recover else R.string.backup_text))
    Option(stringResource(R.string.backup_webdav), R.string.backup_webdav_note, !s3) { s3 = false }
    Option(stringResource(R.string.backup_s3), R.string.backup_s3_note, s3) { s3 = true }
    Field(url, { url = it }, if (s3) R.string.backup_endpoint else R.string.backup_url, uriKeyboard)
    if (s3) {
        Field(region, { region = it }, R.string.backup_region, uriKeyboard)
        Field(bucket, { bucket = it }, R.string.backup_bucket, uriKeyboard)
        Field(prefix, { prefix = it }, R.string.backup_prefix, uriKeyboard)
    }
    Field(user, { user = it }, if (s3) R.string.backup_key else R.string.backup_user, KeyboardOptions(autoCorrectEnabled = false))
    Field(password, { password = it }, if (s3) R.string.backup_secret else R.string.backup_password, secretKeyboard, hidden = true)
    if (asking) {
        Text(stringResource(R.string.backup_exists), color = MaterialTheme.colorScheme.primary)
        PhraseField(phrase) { phrase = it }
    }
    val words = wordsOf(phrase)
    val ready = url.isNotBlank() && user.isNotBlank() && password.isNotEmpty() && (!s3 || bucket.isNotBlank()) &&
        (!asking || words.size == 24)
    if (actions.busy) CircularProgressIndicator()
    Wide(R.string.backup_on, !actions.busy && ready) {
        val storage = if (s3) Storage.S3(url.trim(), region.trim(), bucket.trim(), prefix.trim(), user.trim(), password)
        else Storage.WebDav(url.trim(), user.trim(), password)
        val known = recovering ?: words.joinToString(" ").takeIf { asking }
        actions.run({ found: Boolean ->
            asking = !found
            if (found) {
                session.recovering = null
                done()
            }
        }) {
            try {
                core.setArchive(storage, known)
                true
            } catch (_: MxException.PhraseNeeded) {
                false
            }
        }
    }
}
