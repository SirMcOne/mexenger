package com.app.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Clave de la base, cifrada por otra que nunca sale del Keystore.
 * El archivo contiene el alias de esa otra clave, una línea nueva, IV y cifrado.
 * No exige biometría: impediría sincronizar en segundo plano.
 */
class DbKey(context: Context) {
    private val file = File(context.noBackupFilesDir, "db.key")

    val exists get() = file.exists()

    /** Descifra la clave. Quien llama debe sobrescribir el array. */
    @Throws(GeneralSecurityException::class, IOException::class)
    fun load(): ByteArray {
        val b = file.readBytes()
        val at = b.indexOf('\n'.code.toByte()) + 1
        if (at <= 0 || b.size <= at + IV) throw IOException("archivo de clave dañado")
        val wrap = store().getKey(String(b, 0, at - 1), null) as? SecretKey ?: throw GeneralSecurityException("falta la clave del Keystore")
        return cipher().run {
            init(Cipher.DECRYPT_MODE, wrap, GCMParameterSpec(128, b, at, IV))
            doFinal(b, at + IV, b.size - at - IV)
        }
    }

    /** Aparta la clave junto con su base; su alias del Keystore se conserva. */
    fun setAside(suffix: String) {
        if (file.exists() && !file.renameTo(File(file.path + suffix))) throw IOException("no se pudo apartar la clave")
    }

    /** Clave nueva con alias nuevo: no invalida ninguna anterior. */
    @Throws(GeneralSecurityException::class, IOException::class)
    fun create(): ByteArray {
        val key = ByteArray(32).also(SecureRandom()::nextBytes)
        val alias = "db-" + System.currentTimeMillis()
        val sealed = cipher().run {
            init(Cipher.ENCRYPT_MODE, newWrap(alias))
            "$alias\n".toByteArray() + iv + doFinal(key)
        }
        // Se escribe aparte y se renombra: nunca queda un archivo a medias.
        val tmp = File(file.path + ".tmp")
        tmp.outputStream().use {
            it.write(sealed)
            it.fd.sync()
        }
        if (!tmp.renameTo(file)) throw IOException("no se pudo guardar la clave")
        return key
    }

    private fun newWrap(alias: String): SecretKey {
        return try {
            generate(alias, strongBox = true)
        } catch (_: StrongBoxUnavailableException) {
            generate(alias, strongBox = false) // Sin chip dedicado se usa el TEE.
        }
    }

    private fun generate(alias: String, strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setIsStrongBoxBacked(strongBox)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE).run {
            init(spec)
            generateKey()
        }
    }

    private fun store() = KeyStore.getInstance(STORE).apply { load(null) }
    private fun cipher() = Cipher.getInstance("AES/GCM/NoPadding")

    private companion object {
        const val STORE = "AndroidKeyStore"
        const val IV = 12
    }
}
