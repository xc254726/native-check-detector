package com.example.nativecheck.adb

import android.annotation.SuppressLint
import android.content.SharedPreferences
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.annotation.RequiresApi
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Principal
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.RSAKeyGenParameterSpec
import java.security.spec.RSAPublicKeySpec
import java.util.Date
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import java.security.Key
import javax.crypto.spec.GCMParameterSpec
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedKeyManager
import javax.net.ssl.X509ExtendedTrustManager

/**
 * ADB 配对用的 RSA 密钥。
 * 移植自 Shizuku 的 AdbKey，但证书用自签方式生成（不依赖 BouncyCastle）。
 */
class AdbKey(private val adbKeyStore: AdbKeyStore, private val name: String) {

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val ENCRYPTION_KEY_ALIAS = "_nc_adbkey_encryption_key_"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val IV_SIZE_IN_BYTES = 12
        private const val TAG_SIZE_IN_BYTES = 16
    }

    private val encryptionKey: Key
    private val privateKey: RSAPrivateKey
    private val publicKey: RSAPublicKey
    private val certificate: X509Certificate

    init {
        encryptionKey = getOrCreateEncryptionKey() ?: error("Failed to generate encryption key")
        privateKey = getOrCreatePrivateKey()
        publicKey = KeyFactory.getInstance("RSA")
            .generatePublic(RSAPublicKeySpec(privateKey.modulus, RSAKeyGenParameterSpec.F4)) as RSAPublicKey
        certificate = createSelfSignedCertificate(privateKey, publicKey)
    }

    val adbPublicKey: ByteArray
        get() = publicKey.adbEncoded(name)

    private fun getOrCreateEncryptionKey(): Key? {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE)
        keyStore.load(null)
        return keyStore.getKey(ENCRYPTION_KEY_ALIAS, null) ?: run {
            val spec = KeyGenParameterSpec.Builder(
                ENCRYPTION_KEY_ALIAS,
                KeyProperties.PURPOSE_DECRYPT or KeyProperties.PURPOSE_ENCRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
            val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            kg.init(spec)
            kg.generateKey()
        }
    }

    private fun encrypt(plaintext: ByteArray, aad: ByteArray?): ByteArray? {
        if (plaintext.size > Int.MAX_VALUE - IV_SIZE_IN_BYTES - TAG_SIZE_IN_BYTES) return null
        val ciphertext = ByteArray(IV_SIZE_IN_BYTES + plaintext.size + TAG_SIZE_IN_BYTES)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, encryptionKey)
        cipher.updateAAD(aad)
        cipher.doFinal(plaintext, 0, plaintext.size, ciphertext, IV_SIZE_IN_BYTES)
        System.arraycopy(cipher.iv, 0, ciphertext, 0, IV_SIZE_IN_BYTES)
        return ciphertext
    }

    private fun decrypt(ciphertext: ByteArray, aad: ByteArray?): ByteArray? {
        if (ciphertext.size < IV_SIZE_IN_BYTES + TAG_SIZE_IN_BYTES) return null
        val params = GCMParameterSpec(8 * TAG_SIZE_IN_BYTES, ciphertext, 0, IV_SIZE_IN_BYTES)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, encryptionKey, params)
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertext, IV_SIZE_IN_BYTES, ciphertext.size - IV_SIZE_IN_BYTES)
    }

    private fun getOrCreatePrivateKey(): RSAPrivateKey {
        var privateKey: RSAPrivateKey? = null
        val aad = ByteArray(16)
        "adbkey".toByteArray().copyInto(aad)

        var ciphertext = adbKeyStore.get()
        if (ciphertext != null) {
            try {
                val plaintext = decrypt(ciphertext, aad)
                privateKey = KeyFactory.getInstance("RSA")
                    .generatePrivate(PKCS8EncodedKeySpec(plaintext)) as RSAPrivateKey
            } catch (_: Exception) {
            }
        }
        if (privateKey == null) {
            val kg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA)
            kg.initialize(RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4))
            privateKey = kg.generateKeyPair().private as RSAPrivateKey
            ciphertext = encrypt(privateKey.encoded, aad)
            if (ciphertext != null) adbKeyStore.put(ciphertext)
        }
        return privateKey
    }

    private fun createSelfSignedCertificate(
        privateKey: RSAPrivateKey,
        publicKey: RSAPublicKey,
    ): X509Certificate {
        // 生成一个自签 X.509 v3 证书：TLS 客户端认证只需要提供证书链，无需 CA 签名
        val certBuilder = SelfSignedCert(privateKey, publicKey).build()
        return CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(certBuilder)) as X509Certificate
    }

    private val keyManager
        get() = object : X509ExtendedKeyManager() {
            private val alias = "key"
            override fun chooseClientAlias(
                keyTypes: Array<out String>, issuers: Array<out Principal>?, socket: Socket?,
            ): String? {
                for (kt in keyTypes) if (kt == "RSA") return alias
                return null
            }

            override fun getCertificateChain(alias: String?): Array<X509Certificate>? =
                if (alias == this.alias) arrayOf(certificate) else null

            override fun getPrivateKey(alias: String?): PrivateKey? =
                if (alias == this.alias) privateKey else null

            override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? = null
            override fun getServerAliases(keyType: String, issuers: Array<out Principal>?): Array<String>? = null
            override fun chooseServerAlias(
                keyType: String, issuers: Array<out Principal>?, socket: Socket?,
            ): String? = null
        }

    private val trustManager
        get() = @RequiresApi(Build.VERSION_CODES.R)
        object : X509ExtendedTrustManager() {
            @SuppressLint("TrustAllX509TrustManager")
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) {}
            @SuppressLint("TrustAllX509TrustManager")
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) {}
            @SuppressLint("TrustAllX509TrustManager")
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            @SuppressLint("TrustAllX509TrustManager")
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) {}
            @SuppressLint("TrustAllX509TrustManager")
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) {}
            @SuppressLint("TrustAllX509TrustManager")
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }

    @get:RequiresApi(Build.VERSION_CODES.R)
    val sslContext: SSLContext by lazy {
        val ctx = SSLContext.getInstance("TLSv1.3")
        ctx.init(arrayOf(keyManager), arrayOf(trustManager), SecureRandom())
        ctx
    }
}

interface AdbKeyStore {
    fun put(bytes: ByteArray)
    fun get(): ByteArray?
}

class PreferenceAdbKeyStore(private val preference: SharedPreferences) : AdbKeyStore {
    private val preferenceKey = "adbkey"
    override fun put(bytes: ByteArray) {
        preference.edit().putString(preferenceKey, Base64.encodeToString(bytes, Base64.NO_WRAP)).apply()
    }

    override fun get(): ByteArray? {
        val s = preference.getString(preferenceKey, null) ?: return null
        return Base64.decode(s, Base64.NO_WRAP)
    }
}

private const val ANDROID_PUBKEY_MODULUS_SIZE = 2048 / 8
private const val ANDROID_PUBKEY_MODULUS_SIZE_WORDS = ANDROID_PUBKEY_MODULUS_SIZE / 4
private const val RSAPublicKey_Size = 524

private fun BigInteger.toAdbEncoded(): IntArray {
    val encoded = IntArray(ANDROID_PUBKEY_MODULUS_SIZE_WORDS)
    val r32 = BigInteger.ZERO.setBit(32)
    var tmp = this.add(BigInteger.ZERO)
    for (i in 0 until ANDROID_PUBKEY_MODULUS_SIZE_WORDS) {
        val out = tmp.divideAndRemainder(r32)
        tmp = out[0]
        encoded[i] = out[1].toInt()
    }
    return encoded
}

private fun RSAPublicKey.adbEncoded(name: String): ByteArray {
    val r32 = BigInteger.ZERO.setBit(32)
    val n0inv = modulus.remainder(r32).modInverse(r32).negate()
    val r = BigInteger.ZERO.setBit(ANDROID_PUBKEY_MODULUS_SIZE * 8)
    val rr = r.modPow(BigInteger.valueOf(2), modulus)
    val buffer = ByteBuffer.allocate(RSAPublicKey_Size).order(ByteOrder.LITTLE_ENDIAN)
    buffer.putInt(ANDROID_PUBKEY_MODULUS_SIZE_WORDS)
    buffer.putInt(n0inv.toInt())
    modulus.toAdbEncoded().forEach { buffer.putInt(it) }
    rr.toAdbEncoded().forEach { buffer.putInt(it) }
    buffer.putInt(publicExponent.toInt())
    val base64Bytes = Base64.encode(buffer.array(), Base64.NO_WRAP)
    val nameBytes = " $name\u0000".toByteArray()
    val bytes = ByteArray(base64Bytes.size + nameBytes.size)
    base64Bytes.copyInto(bytes)
    nameBytes.copyInto(bytes, base64Bytes.size)
    return bytes
}

/** 极简自签 X.509 证书生成器（DER 编码）。 */
private class SelfSignedCert(
    private val privateKey: RSAPrivateKey,
    private val publicKey: RSAPublicKey,
) {
    fun build(): ByteArray {
        // 这里生成的是最小可用的 X.509 证书（RSA-SHA256 签名）。
        // 为保持实现简单，证书主题/签发者均为 CN=00。
        val tbs = buildTbs()
        val sig = sign(tbs)
        val alg = algorithmIdentifier()
        val out = DerWriter()
        out.writeSequence {
            writeRaw(tbs)
            writeRaw(alg)
            writeBitString(sig)
        }
        return out.toByteArray()
    }

    private fun buildTbs(): ByteArray {
        val w = DerWriter()
        w.writeSequence {
            // version [0] EXPLICIT v3
            writeExplicit(0, byteArrayOf(0x02, 0x01, 0x02))
            // serialNumber
            writeInteger(BigInteger.ONE)
            // signature
            writeRaw(algorithmIdentifier())
            // issuer
            writeName("CN=00")
            // validity
            writeSequence {
                writeUtcTime("200101000000Z")
                writeUtcTime("350101000000Z")
            }
            // subject
            writeName("CN=00")
            // subjectPublicKeyInfo
            writeRaw(subjectPublicKeyInfo())
        }
        return w.toByteArray()
    }

    private fun subjectPublicKeyInfo(): ByteArray {
        val w = DerWriter()
        w.writeSequence {
            writeRaw(algorithmIdentifier())
            writeBitString(publicKey.encoded)
        }
        return w.toByteArray()
    }

    private fun algorithmIdentifier(): ByteArray {
        val w = DerWriter()
        w.writeSequence {
            writeOid("1.2.840.113549.1.1.11") // sha256WithRSAEncryption
            writeNull()
        }
        return w.toByteArray()
    }

    private fun sign(data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
        cipher.init(Cipher.ENCRYPT_MODE, privateKey)
        return cipher.doFinal(data)
    }
}

/** 极简 DER 编码器。 */
private class DerWriter {
    private val out = java.io.ByteArrayOutputStream()

    fun toByteArray(): ByteArray = out.toByteArray()

    fun writeRaw(b: ByteArray) { out.write(b) }
    fun writeNull() { out.write(byteArrayOf(0x05, 0x00)) }
    fun writeInteger(v: BigInteger) {
        val b = v.toByteArray()
        out.write(0x02); writeLength(b.size); out.write(b)
    }

    fun writeOid(oid: String) {
        val parts = oid.split('.').map { it.toInt() }
        val buf = java.io.ByteArrayOutputStream()
        buf.write(parts[0] * 40 + parts[1])
        for (i in 2 until parts.size) writeOidPart(buf, parts[i])
        val b = buf.toByteArray()
        out.write(0x06); writeLength(b.size); out.write(b)
    }

    private fun writeOidPart(buf: java.io.ByteArrayOutputStream, value: Int) {
        var v = value
        val tmp = ArrayList<Int>()
        do { tmp.add(v and 0x7F); v = v ushr 7 } while (v > 0)
        for (i in tmp.indices.reversed()) {
            buf.write(if (i == 0) tmp[i] else tmp[i] or 0x80)
        }
    }

    fun writeBitString(b: ByteArray) {
        out.write(0x03); writeLength(b.size + 1); out.write(0); out.write(b)
    }

    fun writeUtcTime(s: String) {
        val b = s.toByteArray(Charsets.US_ASCII)
        out.write(0x17); writeLength(b.size); out.write(b)
    }

    fun writeName(dn: String) {
        // 只支持 CN=xx
        val cn = dn.substringAfter("CN=")
        val w = DerWriter()
        w.writeSequence {
            writeSequence {
                writeOid("2.5.4.3")
                writeUtf8(cn)
            }
        }
        out.write(0x30); writeLength(w.toByteArray().size - 2); writeRaw(w.toByteArray().copyOfRange(2, w.toByteArray().size))
    }

    fun writeUtf8(s: String) {
        val b = s.toByteArray(Charsets.UTF_8)
        out.write(0x0C); writeLength(b.size); out.write(b)
    }

    fun writeExplicit(tag: Int, content: ByteArray) {
        out.write(0xA0 or tag); writeLength(content.size); out.write(content)
    }

    fun writeSequence(block: DerWriter.() -> Unit) {
        val w = DerWriter(); w.block()
        val b = w.toByteArray()
        out.write(0x30); writeLength(b.size); out.write(b)
    }

    private fun writeLength(len: Int) {
        if (len < 0x80) {
            out.write(len)
        } else {
            val bytes = ArrayList<Int>()
            var v = len
            while (v > 0) { bytes.add(v and 0xFF); v = v ushr 8 }
            out.write(0x80 or bytes.size)
            for (i in bytes.indices.reversed()) out.write(bytes[i])
        }
    }
}
