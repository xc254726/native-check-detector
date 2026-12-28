package com.example.nativecheck.adb

import android.os.Build
import android.util.Log
import androidx.annotation.RequiresApi
import java.io.Closeable
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import javax.net.ssl.SSLSocket

/**
 * ADB 无线调试配对客户端（纯 Java 版，替代 Shizuku 的 native PairingContext）。
 * 流程：TLS 握手 → 导出密钥材料 → SPAKE2 交换 → PeerInfo 交换。
 */
@RequiresApi(Build.VERSION_CODES.R)
class AdbPairingClient(
    private val host: String,
    private val port: Int,
    private val pairCode: String,
    private val key: AdbKey,
) : Closeable {

    private companion object {
        const val TAG = "AdbPairingClient"
        const val HEADER_VERSION = 1.toByte()
        const val MAX_PEER_INFO_SIZE = 8192
        const val MAX_PAYLOAD_SIZE = MAX_PEER_INFO_SIZE * 2
        const val EXPORTED_KEY_LABEL = "adb-label\u0000"
        const val EXPORTED_KEY_SIZE = 64
        const val HEADER_SIZE = 6
        const val TYPE_SPAKE2 = 0.toByte()
        const val TYPE_PEER_INFO = 1.toByte()
    }

    private lateinit var socket: Socket
    private lateinit var input: DataInputStream
    private lateinit var output: DataOutputStream
    private lateinit var session: PairingSession

    fun start(): Boolean {
        return try {
            setupTls()
            if (!exchangeSpake2()) return false
            exchangePeerInfo()
        } catch (t: Throwable) {
            Log.w(TAG, "pairing failed", t)
            false
        }
    }

    private fun setupTls() {
        socket = Socket(host, port)
        socket.tcpNoDelay = true
        val ssl = key.sslContext.socketFactory
            .createSocket(socket, host, port, true) as SSLSocket
        ssl.startHandshake()
        input = DataInputStream(ssl.inputStream)
        output = DataOutputStream(ssl.outputStream)

        val keyMaterial = exportKeyingMaterial(ssl, EXPORTED_KEY_LABEL, EXPORTED_KEY_SIZE)
        val codeBytes = pairCode.toByteArray()
        val password = ByteArray(codeBytes.size + keyMaterial.size)
        codeBytes.copyInto(password)
        keyMaterial.copyInto(password, codeBytes.size)
        session = PairingSession(password)
    }

    private fun exchangeSpake2(): Boolean {
        val msg = session.message()
        writePacket(TYPE_SPAKE2, msg)
        val header = readHeader() ?: return false
        if (header.first != TYPE_SPAKE2) return false
        val their = ByteArray(header.second)
        input.readFully(their)
        return session.initCipher(their)
    }

    private fun exchangePeerInfo(): Boolean {
        val buf = ByteBuffer.allocate(MAX_PEER_INFO_SIZE).order(ByteOrder.BIG_ENDIAN)
        buf.put(0.toByte()) // type: ADB_RSA_PUB_KEY
        val pub = key.adbPublicKey
        buf.put(pub, 0, pub.size.coerceAtMost(MAX_PEER_INFO_SIZE - 1))
        val plain = buf.array()
        val encrypted = session.encrypt(plain) ?: return false
        writePacket(TYPE_PEER_INFO, encrypted)

        val header = readHeader() ?: return false
        if (header.first != TYPE_PEER_INFO) return false
        val their = ByteArray(header.second)
        input.readFully(their)
        val decrypted = session.decrypt(their) ?: return false
        return decrypted.size == MAX_PEER_INFO_SIZE
    }

    private fun writePacket(type: Byte, payload: ByteArray) {
        val header = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.BIG_ENDIAN)
        header.put(HEADER_VERSION)
        header.put(type)
        header.putInt(payload.size)
        output.write(header.array())
        output.write(payload)
        output.flush()
    }

    private fun readHeader(): Pair<Byte, Int>? {
        val bytes = ByteArray(HEADER_SIZE)
        input.readFully(bytes)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
        val version = buf.get()
        val type = buf.get()
        val payload = buf.int
        if (version != HEADER_VERSION) return null
        if (payload <= 0 || payload > MAX_PAYLOAD_SIZE) return null
        return type to payload
    }


    /** 通过反射调用 Conscrypt.exportKeyingMaterial（隐藏 API）。 */
    private fun exportKeyingMaterial(ssl: SSLSocket, label: String, length: Int): ByteArray {
        val cls = Class.forName("com.android.org.conscrypt.Conscrypt")
        val m = cls.getMethod(
            "exportKeyingMaterial", SSLSocket::class.java, String::class.java, ByteArray::class.java, Int::class.javaPrimitiveType
        )
        return m.invoke(null, ssl, label, null, length) as ByteArray
    }

    override fun close() {
        runCatching { input.close() }
        runCatching { output.close() }
        runCatching { socket.close() }
        if (::session.isInitialized) session.destroy()
    }
}
