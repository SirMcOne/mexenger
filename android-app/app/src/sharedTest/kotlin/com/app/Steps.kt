package com.app

import android.view.WindowManager.LayoutParams.FLAG_SECURE
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.AndroidComposeTestRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import kotlin.test.assertEquals

// Pasos comunes a las pruebas en la JVM y en un dispositivo.

typealias Ui = AndroidComposeTestRule<*, MainActivity>

const val WAIT = 60_000L

fun Ui.awaitText(text: String) =
    waitUntil(WAIT) { onAllNodesWithText(text, substring = true).fetchSemanticsNodes().isNotEmpty() }

fun Ui.tap(text: String) {
    awaitText(text)
    onNodeWithText(text).performClick()
}

fun Ui.type(label: String, text: String) =
    onNode(hasText(label) and hasSetTextAction()).performScrollTo().performTextReplacement(text)

/** Recorre el alta completa, incluida la comprobación de la frase. */
fun Ui.createIdentity(relay: String, filled: () -> Unit = {}) {
    awaitText("Crea tu identidad")
    type("Nombre que verán tus contactos", "Alicia")
    type("Dirección del relay", relay)
    filled()
    onNodeWithText("Continuar").performScrollTo().performClick()
    awaitText("Anota estas 24")
    val phrase = (1..24).associateWith { n ->
        val prefix = "$n".padStart(2) + "  "
        onNodeWithText(prefix, substring = true).fetchSemanticsNode().config[SemanticsProperties.Text].first().text.removePrefix(prefix)
    }
    assertEquals(FLAG_SECURE, activity.window.attributes.flags and FLAG_SECURE, "la frase no admite capturas")
    onNodeWithText("Ya las anoté").performScrollTo().performClick()
    awaitText("Comprueba la copia")
    for ((n, word) in phrase) {
        val field = "Palabra número $n"
        if (onAllNodesWithText(field).fetchSemanticsNodes().isNotEmpty()) type(field, word)
    }
    onNodeWithText("Crear identidad").performScrollTo().performClick()
    awaitText("Todavía no hay conversaciones")
    assertEquals(0, activity.window.attributes.flags and FLAG_SECURE)
}
