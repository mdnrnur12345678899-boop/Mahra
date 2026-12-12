package com.example.data

import com.example.security.vault.SecureVault

object FirebaseConfig {
    val RTDB_URL: String get() = SecureVault.firebaseRtdbUrl
    val APP_CONTROL_PATH: String get() = SecureVault.firebaseAppControlPath
    val BASE_URLS_PATH: String get() = SecureVault.firebaseBaseUrlsPath
    val USED_PHOTOS_SHALLOW_PATH: String get() = SecureVault.firebaseUsedPhotosShallowPath
    val USED_PHOTOS_DIR: String get() = SecureVault.firebaseUsedPhotosDir
    val DEFAULT_TELEGRAM_HANDLE: String get() = SecureVault.defaultTelegramHandle
    val DEFAULT_TELEGRAM_URL: String get() = SecureVault.defaultTelegramUrl
    val DEFAULT_OFF_NOTICE: String get() = SecureVault.defaultOffNotice
}
