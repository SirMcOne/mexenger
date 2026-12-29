package com.app.data

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.graphics.ImageDecoder
import android.net.Uri
import android.provider.OpenableColumns
import androidx.core.graphics.createBitmap
import androidx.core.graphics.scale
import com.app.core.Conversation
import com.app.core.Core
import com.app.core.FileReader
import com.app.core.FileSource
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

const val MAX_FILE = 100L shl 20
/** Más grande no se abre dentro de la app. */
const val MAX_VIEW = 30L shl 20

private const val MAX_IMAGE = 64 shl 20
private const val PHOTO_SIDE = 2560
private const val THUMB_SIDE = 320
private const val THUMB_BYTES = 16 shl 10
private const val PART = 1_048_576u

/** Último mensaje, para listas y notificaciones. */
val Conversation.preview: String? get() = lastText ?: lastFile?.let { "📎 $it" }

/** Algo elegido para enviar, aún sin cifrar. */
class Outgoing(
    val name: String, val mime: String, val size: Long?, val preview: Bitmap?, val thumbnail: ByteArray?,
    /** Verdadero si se rehízo la imagen y no conserva sus metadatos. */
    val clean: Boolean, private val open: () -> InputStream,
) {
    fun send(core: Core, convId: String) {
        open().use { input ->
            val source = object : FileSource {
                override fun read(max: UInt): ByteArray? = try {
                    val b = ByteArray(max.toInt())
                    val n = input.read(b)
                    if (n < 0) ByteArray(0) else b.copyOf(n)
                } catch (_: IOException) {
                    null
                }
            }
            core.sendFile(convId, source, name, mime, thumbnail)
        }
    }
}

/** Vuelve a crear la imagen: así no lleva ubicación, fecha ni otros datos. */
fun Context.readPhoto(uri: Uri): Outgoing {
    val photo = decode(read(uri), PHOTO_SIDE)
    val bytes = photo.jpeg(85)
    val name = "foto-" + SimpleDateFormat("yyyyMMdd-HHmmss", Locale.ROOT).format(Date()) + ".jpg"
    return Outgoing(name, "image/jpeg", bytes.size.toLong(), photo.fit(THUMB_SIDE), photo.thumbnail(), true) {
        ByteArrayInputStream(bytes)
    }
}

/** Cualquier archivo, sin modificarlo. */
fun Context.readFile(uri: Uri): Outgoing = try {
    var name = "archivo"
    var size: Long? = null
    contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { c ->
        if (c.moveToFirst()) {
            name = c.getString(0) ?: name
            size = if (c.isNull(1)) null else c.getLong(1)
        }
    }
    val mime = contentResolver.getType(uri) ?: "application/octet-stream"
    val image = if (!mime.startsWith("image/")) null else try {
        decode(read(uri), THUMB_SIDE)
    } catch (_: IOException) {
        null // No sabemos mostrarla, pero se puede enviar.
    }
    Outgoing(name, mime, size, image, image?.thumbnail(), false) {
        contentResolver.openInputStream(uri) ?: throw IOException("no se puede abrir")
    }
} catch (e: SecurityException) {
    throw IOException(e)
}

private fun Context.read(uri: Uri): ByteArray = try {
    val out = ByteArrayOutputStream()
    val part = ByteArray(64 shl 10)
    (contentResolver.openInputStream(uri) ?: throw IOException("no se puede abrir")).use { input ->
        while (true) {
            val n = input.read(part)
            if (n < 0) break
            out.write(part, 0, n)
            if (out.size() > MAX_IMAGE) throw IOException("imagen demasiado grande")
        }
    }
    out.toByteArray()
} catch (e: SecurityException) {
    throw IOException(e)
}

private fun decode(bytes: ByteArray, side: Int): Bitmap =
    ImageDecoder.decodeBitmap(ImageDecoder.createSource(ByteBuffer.wrap(bytes))) { d, info, _ ->
        val scale = side.toFloat() / maxOf(info.size.width, info.size.height)
        if (scale < 1) {
            d.setTargetSize(maxOf(1, (info.size.width * scale).toInt()), maxOf(1, (info.size.height * scale).toInt()))
        }
        d.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
    }

private fun Bitmap.fit(side: Int): Bitmap {
    val k = side.toFloat() / maxOf(width, height)
    if (k >= 1) return this
    return scale(maxOf(1, (width * k).toInt()), maxOf(1, (height * k).toInt()))
}

private fun Bitmap.jpeg(quality: Int): ByteArray {
    // JPEG no tiene transparencia.
    val flat = if (!hasAlpha()) this else createBitmap(width, height).also {
        android.graphics.Canvas(it).apply { drawColor(Color.WHITE); drawBitmap(this@jpeg, 0f, 0f, null) }
    }
    return ByteArrayOutputStream().also { flat.compress(Bitmap.CompressFormat.JPEG, quality, it) }.toByteArray()
}

private fun Bitmap.thumbnail(): ByteArray? {
    for (side in listOf(THUMB_SIDE, 240, 160)) for (quality in listOf(75, 55, 35)) {
        fit(side).jpeg(quality).let { if (it.size <= THUMB_BYTES) return it }
    }
    return null
}

/**
 * Imagen recibida. Las medidas las declara quien la envió: se comprueban antes
 * de reservar memoria.
 */
fun decodeUntrusted(bytes: ByteArray, side: Int, maxPixels: Long): Bitmap? {
    val o = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    BitmapFactory.decodeByteArray(bytes, 0, bytes.size, o)
    if (o.outWidth <= 0 || o.outHeight <= 0 || o.outWidth.toLong() * o.outHeight > maxPixels) return null
    return try {
        decode(bytes, side)
    } catch (_: IOException) {
        null
    }
}

fun decodeThumbnail(bytes: ByteArray): Bitmap? = decodeUntrusted(bytes, THUMB_SIDE, 1L shl 20)

private inline fun FileReader.parts(block: (ByteArray) -> Unit) {
    var at = 0uL
    while (true) {
        val b = readAt(at, PART)
        if (b.isEmpty()) return
        block(b)
        at += b.size.toUInt()
    }
}

/** Imagen completa para verla en pantalla, o nulo si no se puede mostrar. */
fun Core.image(eventId: String): Bitmap? {
    if (fileInfo(eventId).size.toLong() > MAX_VIEW) return null
    val out = ByteArrayOutputStream()
    openFile(eventId).use { r -> r.parts { out.write(it) } }
    return decodeUntrusted(out.toByteArray(), PHOTO_SIDE, 100_000_000)
}

/** Guarda una copia sin cifrar donde eligió el usuario. */
fun Core.export(eventId: String, to: OutputStream) = openFile(eventId).use { r -> r.parts(to::write) }
