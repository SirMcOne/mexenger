package com.app.ui

import android.os.Build
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewmodel.compose.viewModel
import com.app.R
import com.app.core.generatePhrase
import com.app.data.Session

/** Sobrevive a los giros, pero la frase nunca llega al estado guardado en disco. */
class SetupModel : ViewModel() {
    enum class Step { PROFILE, PHRASE, CHECK, RESTORE, LINK }

    var step by mutableStateOf(Step.PROFILE)
    val phrase: List<String> = generatePhrase().split(" ")

    /** Posiciones que se piden para comprobar la copia. */
    val asked: List<Int> = phrase.indices.shuffled().take(3).sorted()
}

@Composable
fun Setup(session: Session, model: SetupModel = viewModel()) {
    val actions = rememberActions()
    var name by rememberSaveable { mutableStateOf("") }
    var relay by rememberSaveable { mutableStateOf("") }
    var code by rememberSaveable { mutableStateOf("") }
    val back = when (model.step) {
        SetupModel.Step.PROFILE -> null
        SetupModel.Step.CHECK -> SetupModel.Step.PHRASE
        else -> SetupModel.Step.PROFILE
    }
    BackHandler(back != null) { model.step = back!! }

    var device by rememberSaveable { mutableStateOf(Build.MODEL.orEmpty()) }

    fun create(phrase: String, restored: Boolean) =
        actions.run { session.create(phrase, name, relay.trim(), code.trim().ifEmpty { null }, restored) }

    val title = when (model.step) {
        SetupModel.Step.PROFILE -> R.string.setup_title
        SetupModel.Step.PHRASE -> R.string.phrase_title
        SetupModel.Step.CHECK -> R.string.check_title
        SetupModel.Step.RESTORE -> R.string.restore
        SetupModel.Step.LINK -> R.string.link_title
    }
    Screen(stringResource(title), actions, back?.let { b -> { model.step = b } }) { padding ->
        Form(padding) {
            when (model.step) {
                SetupModel.Step.PROFILE -> {
                    Text(stringResource(R.string.setup_text))
                    Field(name, { name = it }, R.string.setup_name, KeyboardOptions(KeyboardCapitalization.Words))
                    Field(relay, { relay = it }, R.string.setup_relay, uriKeyboard, stringResource(R.string.setup_relay_hint))
                    Field(code, { code = it }, R.string.setup_code, secretKeyboard)
                    val ready = name.isNotBlank() && relay.isNotBlank()
                    Wide(R.string.next, ready) { model.step = SetupModel.Step.PHRASE }
                    TextButton({ model.step = SetupModel.Step.RESTORE }, enabled = ready) {
                        Text(stringResource(R.string.setup_restore))
                    }
                    TextButton({ model.step = SetupModel.Step.LINK }) { Text(stringResource(R.string.setup_link)) }
                }
                SetupModel.Step.PHRASE -> {
                    Secure()
                    Text(stringResource(R.string.phrase_text))
                    Words(model.phrase)
                    Wide(R.string.phrase_done) { model.step = SetupModel.Step.CHECK }
                }
                SetupModel.Step.CHECK -> Check(model, !actions.busy) { create(model.phrase.joinToString(" "), false) }
                SetupModel.Step.LINK -> {
                    Text(stringResource(R.string.link_intro))
                    Field(device, { device = it }, R.string.setup_device, KeyboardOptions(KeyboardCapitalization.Words))
                    Field(relay, { relay = it }, R.string.setup_relay, uriKeyboard, stringResource(R.string.setup_relay_hint))
                    Field(code, { code = it }, R.string.setup_code, secretKeyboard)
                    Wide(R.string.link_action, !actions.busy && device.isNotBlank() && relay.isNotBlank()) {
                        actions.run { session.link(device, relay.trim(), code.trim().ifEmpty { null }) }
                    }
                }
                SetupModel.Step.RESTORE -> Restore(!actions.busy) { create(it, true) }
            }
        }
    }
}

@Composable
private fun Words(words: List<String>) {
    Row(Modifier.fillMaxWidth(), Arrangement.SpaceEvenly) {
        words.withIndex().chunked(12).forEach { half ->
            Column {
                half.forEach { (i, w) ->
                    Text("${i + 1}".padStart(2) + "  $w", style = MaterialTheme.typography.titleMedium, fontFamily = FontFamily.Monospace)
                }
            }
        }
    }
}

@Composable
private fun Check(model: SetupModel, enabled: Boolean, onDone: () -> Unit) {
    Secure()
    val typed = remember { model.asked.map { mutableStateOf("") } }
    model.asked.forEachIndexed { i, at ->
        val v = typed[i].value.trim().lowercase()
        OutlinedTextField(
            typed[i].value, { typed[i].value = it }, Modifier.fillMaxWidth(),
            label = { Text(stringResource(R.string.check_word, at + 1)) },
            isError = v.isNotEmpty() && !model.phrase[at].startsWith(v),
            supportingText = {
                if (v.isNotEmpty() && !model.phrase[at].startsWith(v)) Text(stringResource(R.string.check_wrong))
            },
            keyboardOptions = secretKeyboard, singleLine = true,
        )
    }
    val ok = model.asked.withIndex().all { (i, at) -> typed[i].value.trim().lowercase() == model.phrase[at] }
    Wide(R.string.create, ok && enabled, onDone)
}

@Composable
private fun Restore(enabled: Boolean, onDone: (String) -> Unit) {
    Secure()
    var phrase by remember { mutableStateOf("") }
    Text(stringResource(R.string.restore_note))
    PhraseField(phrase) { phrase = it }
    val words = wordsOf(phrase)
    Wide(R.string.restore, enabled && words.size == 24) { onDone(words.joinToString(" ")) }
}

@Composable
internal fun PhraseField(value: String, onChange: (String) -> Unit) = OutlinedTextField(
    value, onChange, Modifier.fillMaxWidth(), label = { Text(stringResource(R.string.setup_phrase)) },
    keyboardOptions = secretKeyboard, minLines = 4,
)

internal fun wordsOf(phrase: String) = phrase.lowercase().split(Regex("\\s+")).filter { it.isNotEmpty() }

@Composable
fun Unreadable(session: Session) {
    val actions = rememberActions()
    Screen(stringResource(R.string.unreadable_title), actions) { padding ->
        Form(padding) {
            Text(stringResource(R.string.unreadable_text))
            Wide(R.string.unreadable_action, !actions.busy) { actions.run { session.setAside() } }
        }
    }
}

internal val uriKeyboard = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false)

/** El teclado no debe aprender estas palabras ni sugerirlas. */
internal val secretKeyboard = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false)

@Composable
internal fun Field(
    value: String, onChange: (String) -> Unit, label: Int, keyboard: KeyboardOptions, hint: String? = null, hidden: Boolean = false,
) =
    OutlinedTextField(
        value, onChange, Modifier.fillMaxWidth(), label = { Text(stringResource(label)) },
        placeholder = hint?.let { { Text(it) } }, keyboardOptions = keyboard, singleLine = true,
        visualTransformation = if (hidden) PasswordVisualTransformation() else VisualTransformation.None,
    )

@Composable
fun Wide(label: Int, enabled: Boolean = true, onClick: () -> Unit) =
    Button(onClick, Modifier.fillMaxWidth(), enabled) { Text(stringResource(label)) }
