package com.example.nativecheck.adb

class AdbException(message: String?) : Exception(message)
class AdbInvalidPairingCodeException : Exception("Invalid pairing code")
