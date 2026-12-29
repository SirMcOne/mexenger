package com.app.data

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.ProxyFileDescriptorCallback
import android.os.storage.StorageManager
import android.provider.OpenableColumns
import android.system.ErrnoException
import android.system.OsConstants
import com.app.App
import com.app.core.Core
import com.app.core.FileReader
import com.app.core.MxException
import java.io.FileNotFoundException
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking

/**
 * Presta un archivo a otra app, solo con permiso para esa dirección. Se
 * descifra según lo lee: no queda ninguna copia en claro en el disco.
 */
class FileProvider : ContentProvider() {
    private val handler by lazy { Handler(HandlerThread("files").apply { start() }.looper) }

    override fun onCreate() = true

    private fun core(): Core {
        val s = (context!!.applicationContext as App).session
        runBlocking { s.state.first { it != Session.State.LOADING } }
        return s.core.value ?: throw FileNotFoundException()
    }
    private fun id(uri: Uri) = uri.pathSegments.firstOrNull() ?: throw FileNotFoundException()

    override fun query(uri: Uri, projection: Array<String>?, sel: String?, args: Array<String>?, sort: String?): Cursor? = try {
        val f = core().fileInfo(id(uri))
        val all = mapOf<String, Any>(OpenableColumns.DISPLAY_NAME to f.name, OpenableColumns.SIZE to f.size.toLong())
        val cols = projection?.filter { it in all } ?: all.keys.toList()
        MatrixCursor(cols.toTypedArray(), 1).apply { addRow(cols.map { all[it] }) }
    } catch (_: MxException) {
        null
    } catch (_: FileNotFoundException) {
        null
    }

    override fun getType(uri: Uri): String? = try {
        core().fileInfo(id(uri)).mime
    } catch (_: MxException) {
        null
    } catch (_: FileNotFoundException) {
        null
    }

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
        if (mode != "r") throw FileNotFoundException()
        try {
            val core = core()
            val size = core.fileInfo(id(uri)).size.toLong()
            val sm = context!!.getSystemService(StorageManager::class.java)
            return sm.openProxyFileDescriptor(ParcelFileDescriptor.MODE_READ_ONLY, Reader(core.openFile(id(uri)), size), handler)
        } catch (_: MxException) {
            throw FileNotFoundException()
        }
    }

    internal class Reader(private val r: FileReader, private val size: Long) : ProxyFileDescriptorCallback() {
        override fun onGetSize() = size
        override fun onRead(offset: Long, size: Int, data: ByteArray): Int {
            var n = 0
            try {
                while (n < size) {
                    val b = r.readAt((offset + n).toULong(), (size - n).toUInt())
                    if (b.isEmpty()) break
                    b.copyInto(data, n)
                    n += b.size
                }
            } catch (_: MxException) {
                throw ErrnoException("read", OsConstants.EIO)
            }
            return n
        }
        override fun onRelease() = r.close()
    }

    override fun insert(uri: Uri, values: ContentValues?) = null
    override fun delete(uri: Uri, sel: String?, args: Array<String>?) = 0
    override fun update(uri: Uri, values: ContentValues?, sel: String?, args: Array<String>?) = 0

    companion object {
        fun uri(context: Context, eventId: String, name: String): Uri =
            Uri.Builder().scheme("content").authority(context.packageName + ".files").appendPath(eventId).appendPath(name).build()
    }
}
