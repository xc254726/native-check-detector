package com.example.nativecheck.adb

import com.flyfish233.crypto.spake2.Spake2Context
import com.flyfish233.crypto.spake2.Spake2Role
import java.nio.ByteBuffer
import java.nio.ByteOrder
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * 纯 Java 版 ADB 无线调试配对：SPAKE2 交换 + AES-GCM 加密的 PeerInfo。
 * 对应 Shizuku 的 PairingContext native 实现，但用纯 Java SPAKE2 库代替。
 */
class PairingSession(password: ByteArray) {
    private val ctx = Spake2Context(
        Spake2Role.Alice,
        "adb pair client".toByteArray(),
        "adb pair server".toByteArray(),
    )
    private var myMsg: ByteArray = ctx.generateMessage(password)
    private var encKey: ByteArray? = null
    private var encSeq = 0L
    private var decSeq = 0L

    fun message(): ByteArray = myMsg

    /** 处理对端 SPAKE2 消息，派生 AES-128-GCM 密钥。 */
    fun initCipher(theirMsg: ByteArray): Boolean {
        return try {
            val keyMaterial = ctx.processMessage(theirMsg)
            val key = hkdfSha256(keyMaterial, "adb pairing_auth aes-128-gcm key".toByteArray(), 16)
            encKey = key
            true
        } catch (_: Throwable) {
            false
        }
    }

    fun encrypt(data: ByteArray): ByteArray? = aead(true, data)
    fun decrypt(data: ByteArray): ByteArray? = aead(false, data)

    private fun aead(encrypt: Boolean, data: ByteArray): ByteArray? {
        val key = encKey ?: return null
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val nonce = ByteArray(12)
            val seq = if (encrypt) encSeq else decSeq
            ByteBuffer.wrap(nonce).order(ByteOrder.LITTLE_ENDIAN).putLong(seq)
            cipher.init(
                if (encrypt) Cipher.ENCRYPT_MODE else Cipher.DECRYPT_MODE,
                SecretKeySpec(key, "AES"),
                GCMParameterSpec(128, nonce),
            )
            val out = cipher.doFinal(data)
            if (encrypt) encSeq++ else decSeq++
            out
        } catch (_: Throwable) {
            null
        }
    }

    fun destroy() {
        runCatching { ctx.destroy() }
    }

    companion object {
        private fun hkdfSha256(ikm: ByteArray, info: ByteArray, length: Int): ByteArray {
            val mac = javax.crypto.Mac.getInstance("HmacSHA256")
            val zero = ByteArray(32)
            mac.init(SecretKeySpec(zero, "HmacSHA256"))
            val prk = mac.doFinal(ikm)
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            // T(1) = HMAC(PRK, info || 0x01)
            mac.update(info)
            mac.update(1.toByte())
            val t1 = mac.doFinal()
            return t1.copyOf(length)
        }
    }
}
