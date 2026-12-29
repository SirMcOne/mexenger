package com.app

import android.security.keystore.KeyGenParameterSpec
import java.io.InputStream
import java.io.OutputStream
import java.security.Key
import java.security.KeyStoreSpi
import java.security.Provider
import java.security.SecureRandom
import java.security.Security
import java.security.cert.Certificate
import java.security.spec.AlgorithmParameterSpec
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import javax.crypto.KeyGeneratorSpi
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

/** Sustituye al Keystore del teléfono, que no existe en la JVM. */
object FakeKeystore : Provider("AndroidKeyStore", 1.0, "pruebas") {
    val stored = HashMap<String, SecretKey>()

    init {
        put("KeyStore.AndroidKeyStore", Store::class.java.name)
        put("KeyGenerator.AES", Generator::class.java.name)
    }

    fun install() {
        stored.clear()
        Security.removeProvider(name)
        Security.addProvider(this)
    }

    class Generator : KeyGeneratorSpi() {
        private lateinit var spec: KeyGenParameterSpec
        override fun engineInit(r: SecureRandom?) = error("falta la especificación")
        override fun engineInit(size: Int, r: SecureRandom?) = error("falta la especificación")
        override fun engineInit(p: AlgorithmParameterSpec, r: SecureRandom?) {
            spec = p as KeyGenParameterSpec
        }
        override fun engineGenerateKey(): SecretKey =
            SecretKeySpec(ByteArray(32).also(SecureRandom()::nextBytes), "AES").also { stored[spec.keystoreAlias] = it }
    }

    class Store : KeyStoreSpi() {
        override fun engineGetKey(alias: String, password: CharArray?): Key? = stored[alias]
        override fun engineLoad(s: InputStream?, p: CharArray?) = Unit
        override fun engineContainsAlias(a: String) = a in stored
        override fun engineIsKeyEntry(a: String) = a in stored
        override fun engineSize() = stored.size
        override fun engineAliases(): Enumeration<String> = Collections.enumeration(stored.keys)
        override fun engineDeleteEntry(a: String) { stored.remove(a) }
        override fun engineGetCertificateChain(a: String): Array<Certificate>? = null
        override fun engineGetCertificate(a: String): Certificate? = null
        override fun engineGetCreationDate(a: String): Date? = null
        override fun engineSetKeyEntry(a: String, k: Key?, p: CharArray?, c: Array<Certificate>?) = throw UnsupportedOperationException()
        override fun engineSetKeyEntry(a: String, k: ByteArray?, c: Array<Certificate>?) = throw UnsupportedOperationException()
        override fun engineSetCertificateEntry(a: String, c: Certificate?) = throw UnsupportedOperationException()
        override fun engineIsCertificateEntry(a: String) = false
        override fun engineGetCertificateAlias(c: Certificate?): String? = null
        override fun engineStore(s: OutputStream?, p: CharArray?) = Unit
    }
}
