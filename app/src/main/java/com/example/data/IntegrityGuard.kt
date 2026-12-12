package com.example.data

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import android.os.Process
import android.util.TypedValue
import com.example.BuildConfig
import com.example.R
import com.example.security.vault.SecureVault
import java.io.BufferedReader
import java.io.File
import java.io.FileReader
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.ZipFile

internal object IntegrityGuard {

    private const val EXPECTED_APP_CLASS = "com.example.App"
    private const val EXPECTED_APP_COMPONENT_FACTORY = "androidx.core.app.CoreComponentFactory"
    private const val APK_SIG_BLOCK_MAGIC_HI = 0x3234206b636f6c42L // "Block 42" LE
    private const val APK_SIG_BLOCK_MAGIC_LO = 0x20676953204b5041L // "APK Sig " LE
    private const val APK_SIG_V2_ID = 0x7109871a
    private const val APK_SIG_V3_ID = 0xf05368c0.toInt()
    private const val APK_SIG_V31_ID = 0x1b93ad61

    // Masked authorized certificate SHA-256 digests (no plaintext cert strings in DEX)
    private val authorizedCertMasks: List<Pair<Int, IntArray>> = listOf(
        // Release (original upstream)
        0x31 to intArrayOf(
            0x5c, 0x16, 0x72, 0xd2, 0xe4, 0xb2, 0xab, 0xd8, 0x0a, 0xcf, 0x6c, 0x9a, 0x64, 0xc1, 0x23, 0x93,
            0xfd, 0xfb, 0xf4, 0xb7, 0xd2, 0x29, 0x76, 0x8f, 0xd5, 0x7d, 0xfb, 0x8e, 0xb1, 0x68, 0x3b, 0x14
        ),
        // Release (workspace my-upload-key.jks)
        0x47 to intArrayOf(
            0x41, 0x70, 0x8b, 0x3a, 0x8b, 0xd5, 0x1d, 0xac, 0x69, 0x5b, 0xd2, 0x7f, 0xe5, 0x6d, 0xff, 0xe9,
            0x2b, 0x75, 0x3b, 0xb6, 0xa8, 0x75, 0xd6, 0xa2, 0x0b, 0xd4, 0x2a, 0xbb, 0x25, 0x4b, 0xd0, 0x4b
        ),
        // Debug (workspace debug.keystore)
        0x5d to intArrayOf(
            0x85, 0x4e, 0x4e, 0x17, 0x44, 0x30, 0x29, 0x29, 0x2e, 0x5a, 0x06, 0x2b, 0x28, 0xcd, 0x02, 0x27,
            0x8a, 0xcd, 0x97, 0x9c, 0x5c, 0x42, 0x0b, 0xcd, 0xc4, 0x64, 0x49, 0xc9, 0x22, 0x85, 0x4e, 0xf0
        ),
        // Debug (upstream primary)
        0x73 to intArrayOf(
            0x4f, 0x74, 0xf2, 0x5a, 0x2b, 0x73, 0xdd, 0x79, 0x69, 0xee, 0x0c, 0x8b, 0xd2, 0x63, 0x72, 0x46,
            0x78, 0xf5, 0xa8, 0xfb, 0x2b, 0x57, 0xc5, 0x9b, 0xf9, 0x25, 0x73, 0x60, 0x3c, 0xe3, 0x3f, 0x12
        ),
        // Debug (upstream secondary)
        0x89 to intArrayOf(
            0x47, 0xee, 0x77, 0x55, 0x24, 0x0e, 0x40, 0x07, 0xd3, 0x08, 0x25, 0xe7, 0xfa, 0xfd, 0xf1, 0xac,
            0x63, 0x65, 0xa9, 0x59, 0xe8, 0x7d, 0x15, 0x63, 0xb1, 0x29, 0x8f, 0xe1, 0x7f, 0xc2, 0x74, 0x3f
        ),
        // Debug (upstream workspace)
        0x9f to intArrayOf(
            0xd7, 0xfe, 0x0c, 0xd2, 0x9a, 0x8e, 0xda, 0xd3, 0xd5, 0xfe, 0x4d, 0xdd, 0xf7, 0x02, 0x35, 0xf9,
            0xd9, 0x8c, 0xd6, 0x48, 0xb0, 0xa4, 0xf8, 0x4f, 0x4e, 0x15, 0x0b, 0xfb, 0xbf, 0x39, 0x35, 0x1c
        ),
        // Debug (current AI Studio workspace debug.keystore)
        0xb5 to intArrayOf(
            0x7c, 0x3f, 0xa8, 0x0b, 0x03, 0x70, 0xf0, 0x1c, 0x67, 0x3c, 0xfd, 0x01, 0x2b, 0xd4, 0x94, 0xfe,
            0xaf, 0xcd, 0x00, 0x16, 0xf3, 0xda, 0x55, 0xf4, 0x3b, 0xc7, 0x90, 0x4c, 0x04, 0x9c, 0x79, 0x52
        ),
        // Debug (this workspace debug.keystore)
        0xcb to intArrayOf(
            0xcb, 0x76, 0xfd, 0x42, 0x48, 0x0b, 0xb4, 0x1b, 0xa4, 0x76, 0x37, 0x44, 0xe7, 0xed, 0xa1, 0xb4,
            0x10, 0x1e, 0x6c, 0x4c, 0x8a, 0xb2, 0x22, 0x12, 0x50, 0x38, 0x94, 0xfd, 0x69, 0xf2, 0xc5, 0x05
        )
    )

    private val blockedClasses = listOf(
        "bin.mt.signature.KillerApplication",
        "cc.binmt.signature.PmsHookApplication",
        "bin.mt.signature.Killer",
        "arm.StubApp",
        "np.App",
        "np.manager.SignatureKiller",
        "de.robv.android.xposed.XposedBridge",
        "org.lsposed.lspd.core.Startup",
        "com.saurik.substrate.MS\$2",
        "io.va.exposed.ExposedApp",
        "top.canyie.pine.Pine",
        "com.swift.sandhook.SandHook"
    )

    private val blockedNativeMarkers = listOf(
        "libmt.so",
        "signaturekiller",
        "frida-agent",
        "frida-gadget",
        "libxposed",
        "lsposed",
        "libsubstrate",
        "libpine.so",
        "libsandhook"
    )

    private val allowedReleaseComponents = setOf(
        "com.example.MainActivity",
        "com.example.CopyOtpActivity",
        "com.example.OtpForegroundService",
        "com.example.service.FbLiteVpnService",
        "com.example.service.FbLiteAccessibilityService",
        "com.example.CopyOtpReceiver",
        "androidx.profileinstaller.ProfileInstallReceiver",
        "androidx.core.content.FileProvider",
        "androidx.startup.InitializationProvider"
    )

    private val expectedDrawables = listOf(
        R.drawable.ic_launcher_art_1796287939474,
        R.drawable.img_pp_female_1_1796293753944,
        R.drawable.img_pp_female_2_1796293754579,
        R.drawable.img_pp_male_1_1796293753858,
        R.drawable.img_pp_male_2_1796293754125,
        R.drawable.img_pp_nature_1_1796293755475,
        R.drawable.ic_launcher_foreground,
        R.drawable.ic_launcher_background,
        R.mipmap.ic_launcher,
        R.mipmap.ic_launcher_round
    )

    // Exact SHA-256 byte hashes (masked, stepMul = 41) for all protected photos and launcher thumbnail
    private val expectedDrawableContentDigests: List<Pair<Int, Pair<Int, IntArray>>> = listOf(
        R.drawable.ic_launcher_art_1796287939474 to (0x12 to intArrayOf(
            0xc2, 0x41, 0x7b, 0x86, 0x4d, 0xfc, 0x77, 0x5c, 0x8f, 0x0e, 0x0f, 0x6a, 0xef, 0xda, 0xe5, 0x7c,
            0xaf, 0xee, 0xac, 0x8d, 0x4c, 0x99, 0xf0, 0xa1, 0xd9, 0xeb, 0x08, 0x8c, 0xa4, 0x44, 0xeb, 0xe7
        )),
        R.drawable.img_pp_female_1_1796293753944 to (0x23 to intArrayOf(
            0xfd, 0x8a, 0x13, 0x79, 0x6a, 0x29, 0x23, 0x6a, 0x15, 0x9a, 0x62, 0x12, 0xb2, 0xd6, 0xd9, 0xc9,
            0x72, 0x51, 0x03, 0x19, 0xd7, 0x65, 0x58, 0x4e, 0x9c, 0xc6, 0x5b, 0xe7, 0x42, 0xe0, 0xee, 0xfc
        )),
        R.drawable.img_pp_female_2_1796293754579 to (0x34 to intArrayOf(
            0xea, 0xb8, 0x95, 0x2f, 0xa6, 0xc4, 0x3d, 0x54, 0xa6, 0x72, 0x4e, 0xc2, 0x9c, 0x75, 0xd0, 0xb7,
            0xe6, 0x1f, 0x4d, 0x24, 0x64, 0x0d, 0x9d, 0x2c, 0xda, 0xde, 0xa9, 0x88, 0xec, 0x07, 0xbf, 0x86
        )),
        R.drawable.img_pp_male_1_1796293753858 to (0x45 to intArrayOf(
            0xfc, 0x00, 0x40, 0x2c, 0x92, 0xb5, 0x1b, 0x4b, 0x8c, 0xc6, 0xb5, 0xe9, 0x09, 0x5d, 0x2e, 0x08,
            0xce, 0x68, 0xae, 0x2a, 0x86, 0xd8, 0xc3, 0xa9, 0xde, 0xd4, 0xa7, 0x26, 0xc3, 0xa9, 0xff, 0xf4
        )),
        R.drawable.img_pp_male_2_1796293754125 to (0x56 to intArrayOf(
            0x1d, 0x09, 0x4a, 0xbe, 0xe1, 0x4d, 0xcc, 0x86, 0x97, 0x22, 0x45, 0xc7, 0xdf, 0xab, 0x74, 0x0c,
            0xf1, 0x21, 0xf0, 0x5a, 0x3e, 0x83, 0x37, 0x05, 0x15, 0x43, 0xb9, 0x54, 0x81, 0x62, 0x9f, 0xed
        )),
        R.drawable.img_pp_nature_1_1796293755475 to (0x67 to intArrayOf(
            0x9f, 0xc3, 0x69, 0x63, 0x51, 0x59, 0xb2, 0x1d, 0xc6, 0x01, 0x55, 0x10, 0x72, 0x4b, 0xc0, 0x56,
            0xf9, 0x52, 0xd8, 0xae, 0xda, 0xe1, 0xe3, 0xb7, 0x63, 0xd5, 0x06, 0x40, 0xca, 0x2d, 0x01, 0xcd
        ))
    )

    // Exact SHA-256 byte hashes (masked, stepMul = 41) required inside APK res/ for all 10 launcher PNGs
    private val requiredApkLauncherIconHashes: List<Pair<Int, IntArray>> = listOf(
        // mipmap-mdpi/ic_launcher.png & round
        0x71 to intArrayOf(0x39, 0x02, 0xfd, 0x57, 0xb4, 0xae, 0xae, 0x76, 0x38, 0x44, 0x6b, 0xc1, 0x0d, 0x31, 0x09, 0xb9, 0x84, 0xee, 0x42, 0xd6, 0xca, 0x80, 0x4b, 0x9b, 0x28, 0x57, 0x1a, 0x36, 0x7a, 0x3b, 0x31, 0xf4),
        0x72 to intArrayOf(0xb0, 0xf3, 0xb7, 0x3b, 0x07, 0x26, 0x4c, 0x76, 0xc3, 0x2c, 0x43, 0x53, 0xce, 0x78, 0xe4, 0x66, 0x0b, 0x55, 0xfb, 0x41, 0x56, 0x34, 0x0b, 0xb3, 0x05, 0x8b, 0x6b, 0xac, 0x37, 0xe7, 0x44, 0xba),
        // mipmap-hdpi/ic_launcher.png & round
        0x73 to intArrayOf(0xab, 0x63, 0x3c, 0xb5, 0x42, 0x0c, 0xdc, 0x0b, 0xb3, 0x6f, 0xf1, 0x96, 0x0c, 0x40, 0x6f, 0xc6, 0xc6, 0xad, 0xd6, 0x00, 0x81, 0x8a, 0xc6, 0x45, 0xe2, 0x34, 0x3d, 0xe8, 0xe4, 0x2a, 0xcc, 0x2b),
        0x74 to intArrayOf(0xc1, 0x22, 0xe3, 0x82, 0x20, 0xb6, 0xfb, 0xdb, 0x73, 0x4c, 0x0e, 0xb6, 0xfd, 0x61, 0x60, 0xaf, 0x1d, 0x1c, 0x94, 0xda, 0xb4, 0x57, 0x15, 0x55, 0x4d, 0x49, 0x8f, 0xe0, 0x4d, 0x95, 0x31, 0x2f),
        // mipmap-xhdpi/ic_launcher.png & round
        0x75 to intArrayOf(0x07, 0x02, 0x6e, 0xf1, 0x76, 0x97, 0x70, 0x4a, 0xc7, 0x48, 0x69, 0xc8, 0x00, 0x43, 0x03, 0xae, 0xd0, 0xab, 0x35, 0xfa, 0x5f, 0x0a, 0x8f, 0x11, 0x86, 0x58, 0x59, 0x1f, 0x88, 0xf0, 0x59, 0x84),
        0x76 to intArrayOf(0x77, 0x85, 0x0d, 0x8d, 0x89, 0xe0, 0x4f, 0xa4, 0xff, 0x25, 0x17, 0xa7, 0xb7, 0xc0, 0xcc, 0xf1, 0x9c, 0x88, 0x0c, 0xc4, 0x4e, 0x5f, 0xaa, 0xb0, 0xa3, 0x69, 0x13, 0x1c, 0x33, 0x17, 0x0b, 0x43),
        // mipmap-xxhdpi/ic_launcher.png & round
        0x77 to intArrayOf(0xa0, 0x9d, 0x34, 0xf6, 0x10, 0x11, 0xe1, 0xde, 0x44, 0x9e, 0x47, 0x5b, 0x7f, 0x07, 0x82, 0x43, 0x44, 0xcb, 0x0f, 0x32, 0x14, 0x3b, 0xd5, 0x83, 0x4d, 0xb5, 0x6c, 0xd1, 0x8b, 0x4e, 0x65, 0xad),
        0x78 to intArrayOf(0xf0, 0xa0, 0x98, 0xa8, 0xe8, 0xc8, 0x82, 0xda, 0x4a, 0x76, 0x27, 0x18, 0x3d, 0xa0, 0xeb, 0xa3, 0xf0, 0x11, 0xd5, 0xb2, 0x02, 0x71, 0xb7, 0xf5, 0x3b, 0x3c, 0xb2, 0x8f, 0x6d, 0x73, 0x44, 0x73),
        // mipmap-xxxhdpi/ic_launcher.png & round
        0x79 to intArrayOf(0xe0, 0x6b, 0xaa, 0xd0, 0x6e, 0x0a, 0x76, 0x84, 0x03, 0x43, 0xff, 0x52, 0x83, 0x51, 0x69, 0xd8, 0x17, 0xf5, 0xa2, 0x0f, 0x67, 0xab, 0xb7, 0xb4, 0x7e, 0x8a, 0xb4, 0xb1, 0x4a, 0x72, 0x3b, 0x82),
        0x7a to intArrayOf(0xfa, 0x35, 0x6d, 0x5e, 0xd1, 0xef, 0xc5, 0xf4, 0xf0, 0xfb, 0x4f, 0x14, 0xbf, 0x8f, 0xa0, 0xb1, 0xfc, 0xf9, 0x71, 0x3a, 0xd1, 0xb4, 0x9d, 0x68, 0x93, 0x95, 0xc6, 0x34, 0x4a, 0x37, 0x6e, 0x92)
    )

    private fun sha256(bytes: ByteArray): ByteArray {
        return MessageDigest.getInstance("SHA-256").digest(bytes)
    }

    private fun verifyBytesMask(actual: ByteArray, seed: Int, masked: IntArray, stepMul: Int): Boolean {
        if (actual.size != 32 || masked.size != 32) return false
        for (i in 0 until 32) {
            val expectedByte = (masked[i] xor ((seed + i * stepMul) and 0xFF)) and 0xFF
            if ((actual[i].toInt() and 0xFF) != expectedByte) return false
        }
        return true
    }

    private fun verifyStringHash(value: String, mseed: Int, masked: IntArray, stepMul: Int = 37): Boolean {
        if (value.isEmpty() || masked.size != 32) return false
        return verifyBytesMask(sha256(value.toByteArray(Charsets.UTF_8)), mseed, masked, stepMul)
    }

    private val expectedStringDigests: List<Pair<() -> String, Pair<Int, IntArray>>> = listOf(
        { Z.RC_BASE_URL } to (0xb6 to intArrayOf(
            0x1e, 0x7d, 0x85, 0x4e, 0xc1, 0xa4, 0x02, 0x22, 0x64, 0xbf, 0x25, 0x40, 0x81, 0xb2, 0xab, 0xd2,
            0xfd, 0xe6, 0xd0, 0x5c, 0xd5, 0x4c, 0xd9, 0xb2, 0xf8, 0x9a, 0x35, 0x9e, 0xb1, 0xb2, 0x49, 0xb7
        )),
        { Z.MK_BASE_URL } to (0x53 to intArrayOf(
            0x86, 0x65, 0xd4, 0xa2, 0x75, 0x98, 0x89, 0x0d, 0xfe, 0x4c, 0x63, 0x34, 0x87, 0x07, 0xf0, 0x00,
            0x66, 0x45, 0xda, 0x50, 0x6d, 0x63, 0xfc, 0x82, 0x6d, 0x55, 0x5e, 0xdc, 0x97, 0xb8, 0x99, 0x13
        )),
        { Z.SL_BASE_URL } to (0x64 to intArrayOf(
            0xc2, 0x94, 0x12, 0x18, 0xda, 0xa3, 0x54, 0x7a, 0x0d, 0x8d, 0x4d, 0x14, 0xcc, 0xae, 0x8d, 0xc6,
            0x94, 0xa0, 0x50, 0x6d, 0xa9, 0xd4, 0x0f, 0x91, 0xf6, 0xbc, 0x1a, 0x53, 0x99, 0xf5, 0x99, 0xe1
        )),
        { Z.ARZEN_BASE_URL } to (0x75 to intArrayOf(
            0x07, 0x5f, 0xef, 0xed, 0x45, 0x31, 0xe8, 0xf2, 0x60, 0x33, 0xe9, 0xa7, 0xec, 0x44, 0x6b, 0x26,
            0x9b, 0x72, 0x89, 0xd7, 0xe8, 0x43, 0x18, 0x54, 0xba, 0x99, 0xa3, 0xec, 0x39, 0xf8, 0x9a, 0x0b
        )),
        { Z.DEFAULT_RC_API_KEY } to (0xc7 to intArrayOf(
            0x98, 0x8f, 0x98, 0xa9, 0x5a, 0x75, 0x56, 0x63, 0xff, 0x8f, 0x6f, 0x82, 0x03, 0xd5, 0xee, 0x77,
            0x76, 0x86, 0x1b, 0x6c, 0x57, 0xc4, 0x62, 0x82, 0xdb, 0xb1, 0x22, 0x9c, 0xf0, 0xe7, 0xed, 0x4e
        )),
        { Z.TELEGRAM_URL } to (0x93 to intArrayOf(
            0x4f, 0x99, 0xaa, 0x9c, 0xe5, 0x6f, 0x8a, 0x17, 0x0d, 0xbf, 0x4b, 0xdd, 0xf6, 0xb2, 0x0f, 0xa1,
            0xad, 0x6f, 0x4e, 0x31, 0x3f, 0x94, 0x24, 0x34, 0x1d, 0xef, 0x5b, 0x0f, 0x72, 0xfe, 0xaf, 0xdd
        )),
        { Z.APP_TITLE } to (0xe8 to intArrayOf(
            0x5e, 0x45, 0x20, 0xa3, 0x5b, 0x62, 0xd8, 0xad, 0x9c, 0x29, 0xe2, 0xa1, 0xb8, 0xdc, 0x1a, 0x85,
            0xf2, 0x8b, 0xa8, 0xe6, 0x80, 0xb0, 0xcf, 0xbb, 0xf9, 0x14, 0xc3, 0xfa, 0x94, 0x54, 0xa6, 0x6a
        )),
        { Z.HUB_TITLE } to (0xf9 to intArrayOf(
            0xd8, 0x2e, 0x6a, 0xa6, 0x6b, 0xa1, 0xfa, 0x58, 0x02, 0xea, 0xa1, 0x66, 0xc0, 0x0f, 0xa1, 0xdf,
            0x9e, 0xb5, 0xe1, 0x49, 0x68, 0x99, 0x61, 0x99, 0xcb, 0x55, 0x9d, 0x1c, 0x8f, 0xcc, 0x90, 0x35
        )),
        { Z.TG_HANDLE } to (0x0a to intArrayOf(
            0x0d, 0x0f, 0x4d, 0x16, 0xfd, 0x4b, 0x3e, 0x5c, 0x3c, 0x91, 0x77, 0xac, 0x2e, 0x2b, 0xb8, 0x13,
            0x4d, 0x8e, 0x4f, 0xd9, 0xb0, 0x6b, 0xa2, 0x7c, 0x40, 0x30, 0xfd, 0x15, 0x04, 0x42, 0x52, 0xc4
        )),
        { Z.FACEBOOK_MOBILE_URL } to (0x1b to intArrayOf(
            0x9e, 0x58, 0x2c, 0x16, 0xf2, 0x56, 0xee, 0x9f, 0xff, 0xed, 0x10, 0xb4, 0xc3, 0xcb, 0xcd, 0xf8,
            0xdf, 0x59, 0xf8, 0x78, 0xaf, 0x5d, 0xa5, 0x2a, 0x21, 0x41, 0x9d, 0x8b, 0xb9, 0xbd, 0xea, 0x19
        )),
        { Z.FACEBOOK_REG_URL } to (0x2c to intArrayOf(
            0xa3, 0xf1, 0x41, 0x83, 0x32, 0x3b, 0x94, 0xc2, 0xaf, 0x40, 0x33, 0x2f, 0x8b, 0x99, 0x5f, 0xfc,
            0x71, 0xa3, 0x4c, 0x96, 0x87, 0x14, 0x84, 0xd3, 0x82, 0xfb, 0xda, 0x58, 0x09, 0x4b, 0x3b, 0xa3
        )),
        { Z.FACEBOOK_MBASIC_URL } to (0x3d to intArrayOf(
            0x14, 0x6d, 0xff, 0x55, 0x92, 0x1b, 0xa6, 0xd9, 0xe3, 0xc2, 0x1a, 0xf4, 0xd6, 0x98, 0xdb, 0x3b,
            0x98, 0x6b, 0xf8, 0x20, 0xdc, 0xea, 0xd2, 0x69, 0xdc, 0x95, 0x8b, 0x4b, 0xf5, 0xc5, 0xf0, 0x67
        )),
        { Z.FACEBOOK_ROOT_URL } to (0x94 to intArrayOf(
            0x4d, 0x35, 0x00, 0xd5, 0x49, 0x0d, 0x5a, 0xba, 0x79, 0xcc, 0x2e, 0xfe, 0x9f, 0x48, 0x8d, 0x32,
            0x62, 0xfa, 0xc7, 0x8d, 0x6e, 0xfb, 0x71, 0xbe, 0x81, 0xfa, 0x69, 0x90, 0x6e, 0xa1, 0xf2, 0xc8
        )),
        { Z.FACEBOOK_PROFILE_DESKTOP_URL } to (0xa5 to intArrayOf(
            0xe4, 0x01, 0x6c, 0x65, 0x42, 0x85, 0xbd, 0x90, 0xd0, 0x78, 0xae, 0x63, 0xe9, 0x30, 0x81, 0x38,
            0x4d, 0x3c, 0x7b, 0x74, 0x60, 0x04, 0x1d, 0x5f, 0x68, 0x7f, 0x3e, 0x10, 0xc9, 0xb8, 0x55, 0x86
        )),
        { Z.FACEBOOK_LIMITED_ROOT_URL } to (0xb7 to intArrayOf(
            0xa6, 0xd8, 0xde, 0x52, 0x5e, 0x74, 0xb0, 0x44, 0x42, 0x82, 0xba, 0x6c, 0x53, 0xe1, 0xa8, 0xaf,
            0xe6, 0x59, 0x73, 0x47, 0x07, 0xa4, 0xcc, 0xab, 0x42, 0x11, 0xde, 0xae, 0x28, 0xd4, 0x7c, 0x42
        )),
        { Z.FACEBOOK_IDENTIFY_URL } to (0x4e to intArrayOf(
            0x89, 0x1c, 0x3d, 0x2c, 0x43, 0x0f, 0xb7, 0x29, 0x7b, 0xe1, 0x44, 0x9c, 0xd9, 0x29, 0xfd, 0x58,
            0xc7, 0x38, 0x68, 0x98, 0x6c, 0xce, 0x15, 0x17, 0x18, 0x06, 0x69, 0x83, 0x18, 0x96, 0x8f, 0xc9
        )),
        { Z.FACEBOOK_CONTACT_POINTS_URL } to (0xc8 to intArrayOf(
            0x98, 0xc1, 0x5e, 0xaa, 0xa8, 0xbf, 0x3e, 0x71, 0xc1, 0x28, 0x6b, 0x9e, 0x87, 0xe5, 0x2e, 0x32,
            0x46, 0xcc, 0x24, 0x16, 0x8f, 0xc4, 0x57, 0xaa, 0x8e, 0xc4, 0x01, 0xdc, 0x54, 0x4b, 0x71, 0xc5
        )),
        { Z.FACEBOOK_2FA_URL } to (0x5f to intArrayOf(
            0x33, 0x42, 0x8a, 0x49, 0xf2, 0xc5, 0x5b, 0xad, 0xf9, 0xc1, 0xfe, 0xc4, 0x95, 0x9b, 0xed, 0x44,
            0x60, 0x57, 0xe0, 0x4b, 0xde, 0x7a, 0xea, 0xe9, 0xae, 0xa2, 0xc2, 0xfc, 0x17, 0x30, 0x46, 0xa8
        )),
        { Z.DONGVAN_OAUTH_URL } to (0xd9 to intArrayOf(
            0x77, 0x6a, 0xd8, 0xeb, 0xcb, 0x62, 0x5c, 0x84, 0x42, 0xc3, 0x66, 0xe1, 0xec, 0xa5, 0x9c, 0xeb,
            0x06, 0x0e, 0x80, 0x46, 0xa4, 0x2b, 0x3f, 0x05, 0xb9, 0xe0, 0xf1, 0x0b, 0x02, 0xaa, 0xca, 0xc4
        )),
        { Z.DONGVAN_CODE_URL } to (0xea to intArrayOf(
            0x24, 0xa2, 0xaf, 0x6a, 0xb5, 0x9c, 0x4d, 0x90, 0x31, 0xb2, 0xf2, 0x03, 0xa6, 0x52, 0xf3, 0x87,
            0x91, 0x68, 0x26, 0x32, 0x5e, 0x55, 0x32, 0xd2, 0x24, 0x8c, 0x6c, 0x90, 0xc0, 0xc8, 0xf9, 0x95
        )),
        { Z.DONGVAN_CHECK_UID_URL } to (0x71 to intArrayOf(
            0x91, 0x2e, 0x21, 0x1f, 0xd2, 0xd3, 0x5a, 0xd9, 0xd2, 0x47, 0xa1, 0xb4, 0x7d, 0xf1, 0x98, 0xd5,
            0xc7, 0xce, 0x8e, 0xeb, 0x72, 0xe9, 0xf8, 0x53, 0xe8, 0xf1, 0xd6, 0x71, 0xde, 0xea, 0xdb, 0xc3
        )),
        { Z.KEY_PREFIX } to (0x82 to intArrayOf(
            0xf4, 0xba, 0xe0, 0xe3, 0xb3, 0xbb, 0x56, 0x0e, 0xa5, 0xf9, 0x67, 0x53, 0xa7, 0x06, 0xb6, 0xd1,
            0x4c, 0x72, 0x3f, 0x3d, 0xcb, 0x95, 0x7f, 0x6e, 0x0b, 0xc7, 0xa1, 0x0f, 0x4b, 0x6c, 0x75, 0xd9
        )),
        { Z.FB_COOKIE_DOMAIN } to (0xfb to intArrayOf(
            0x9e, 0xcf, 0x71, 0x4c, 0x06, 0x0e, 0xc2, 0x78, 0xd7, 0x3e, 0x56, 0x21, 0x2c, 0x4a, 0x45, 0xc0,
            0x19, 0x7a, 0xd2, 0x87, 0xdb, 0xa8, 0x57, 0xf1, 0x17, 0x51, 0xf8, 0x55, 0x6d, 0x5e, 0xf0, 0x72
        )),
        { Z.FB_DOMAIN } to (0x1c to intArrayOf(
            0x2d, 0x58, 0x55, 0xa3, 0x48, 0x37, 0xe7, 0xe4, 0x28, 0xf0, 0x7d, 0x91, 0x0a, 0xd0, 0x59, 0x4c,
            0x3c, 0x16, 0xce, 0x3d, 0x4f, 0xde, 0xf0, 0xe9, 0x71, 0x9b, 0x4d, 0x34, 0xb8, 0x7c, 0xca, 0xe3
        )),
        { Z.FB_LIMITED_REG_PATH } to (0x2d to intArrayOf(
            0x02, 0x25, 0x84, 0x3b, 0x89, 0xb7, 0x28, 0xe3, 0x4e, 0x54, 0x3b, 0x6a, 0x0b, 0x49, 0x64, 0xf6,
            0xb4, 0x30, 0x85, 0x1f, 0xb3, 0x1c, 0x28, 0xfe, 0x8f, 0xf3, 0xd9, 0x3b, 0x28, 0x89, 0xa0, 0x95
        )),
        { Z.FB_REG_PATH } to (0x3e to intArrayOf(
            0xfa, 0xf6, 0x1e, 0xef, 0x88, 0x46, 0x0a, 0xc1, 0x11, 0xad, 0xef, 0xc9, 0xbf, 0x2d, 0x2d, 0x55,
            0xf5, 0xd9, 0xbc, 0xff, 0x88, 0xbf, 0x6c, 0x7c, 0x95, 0xba, 0x4f, 0xa9, 0x09, 0x9e, 0xb4, 0x1d
        ))
    )

    private val expectedAccessibilityLabelDigest = 0x4f to intArrayOf(
        0xb0, 0xf6, 0xa9, 0xe8, 0x7b, 0xb3, 0x79, 0xa3, 0x27, 0xb1, 0x18, 0xe1, 0x2e, 0x29, 0x98, 0x09,
        0x7f, 0xcd, 0xb7, 0xaf, 0xaf, 0x1b, 0x07, 0x6c, 0xa9, 0xc8, 0xd5, 0xa7, 0xcb, 0x06, 0x3e, 0x80
    )

    private val expectedAccessibilityDescDigest = 0x61 to intArrayOf(
        0xdc, 0xcf, 0x4d, 0x4d, 0x0c, 0x20, 0xea, 0x80, 0x82, 0x89, 0x2a, 0x70, 0x39, 0xb8, 0x58, 0xcd,
        0x3b, 0x04, 0xd5, 0x68, 0xb1, 0xb1, 0x0b, 0xa6, 0xaf, 0x3d, 0x24, 0x61, 0x74, 0xea, 0xa8, 0x91
    )

    private fun isAuthorizedCertBytes(certSha256: ByteArray): Boolean {
        if (certSha256.size != 32) return false
        for ((seed, masked) in authorizedCertMasks) {
            if (verifyBytesMask(certSha256, seed, masked, stepMul = 43)) {
                return true
            }
        }
        val seal = BuildConfig.BUILD_CERT_SEAL
        if (seal.length == 64) {
            val appHash = sha256(
                "${SecureVault.expectedPackageName}|${SecureVault.expectedAppTitle}"
                    .toByteArray(Charsets.UTF_8)
            )
            var matched = true
            for (i in 0 until 32) {
                val sealByte = seal.substring(i * 2, i * 2 + 2).toIntOrNull(16) ?: return false
                val expected = (sealByte xor (appHash[i].toInt() and 0xFF) xor ((0xA9 + i * 53) and 0xFF)) and 0xFF
                if ((certSha256[i].toInt() and 0xFF) != expected) {
                    matched = false
                    break
                }
            }
            if (matched) return true
        }
        return false
    }

    private fun extractPmCertDigests(context: Context): List<ByteArray> {
        val digests = mutableListOf<ByteArray>()
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val pi = context.packageManager.getPackageInfo(
                    context.packageName,
                    PackageManager.GET_SIGNING_CERTIFICATES
                )
                val signingInfo = pi.signingInfo
                if (signingInfo != null) {
                    val signers = signingInfo.apkContentsSigners
                        ?.takeIf { it.isNotEmpty() }
                        ?: signingInfo.signingCertificateHistory
                    if (signers != null) {
                        for (sig in signers) {
                            digests.add(sha256(sig.toByteArray()))
                        }
                    }
                }
            } else {
                @Suppress("DEPRECATION")
                val pi = context.packageManager.getPackageInfo(
                    context.packageName,
                    PackageManager.GET_SIGNATURES
                )
                @Suppress("DEPRECATION")
                val signers = pi.signatures
                if (signers != null) {
                    for (sig in signers) {
                        digests.add(sha256(sig.toByteArray()))
                    }
                }
            }
        } catch (_: Throwable) {}
        return digests
    }

    internal fun extractApkFileCertDigests(apkFile: File): List<ByteArray>? {
        if (!apkFile.exists() || !apkFile.canRead()) return null
        val certs = mutableListOf<ByteArray>()
        try {
            RandomAccessFile(apkFile, "r").use { raf ->
                val len = raf.length()
                if (len < 22L) return emptyList()
                val searchSize = minOf(len, 65536L + 22L).toInt()
                val tail = ByteArray(searchSize)
                raf.seek(len - searchSize)
                raf.readFully(tail)

                var eocdRel = -1
                for (i in searchSize - 22 downTo 0) {
                    if (tail[i] == 0x50.toByte() &&
                        tail[i + 1] == 0x4b.toByte() &&
                        tail[i + 2] == 0x05.toByte() &&
                        tail[i + 3] == 0x06.toByte()
                    ) {
                        val commentLen = ((tail[i + 20].toInt() and 0xFF) or
                            ((tail[i + 21].toInt() and 0xFF) shl 8))
                        if (i + 22 + commentLen == searchSize) {
                            eocdRel = i
                            break
                        }
                    }
                }
                if (eocdRel >= 0) {
                    val buf = ByteBuffer.wrap(tail, eocdRel + 16, 4).order(ByteOrder.LITTLE_ENDIAN)
                    val centralDirOffset = buf.int.toLong() and 0xFFFFFFFFL
                    if (centralDirOffset >= 32L && centralDirOffset <= len) {
                        val footer = ByteArray(24)
                        raf.seek(centralDirOffset - 24L)
                        raf.readFully(footer)
                        val fb = ByteBuffer.wrap(footer).order(ByteOrder.LITTLE_ENDIAN)
                        val blockSizeFooter = fb.long
                        val magicLo = fb.long
                        val magicHi = fb.long
                        if (magicLo == APK_SIG_BLOCK_MAGIC_LO &&
                            magicHi == APK_SIG_BLOCK_MAGIC_HI &&
                            blockSizeFooter in 24L..minOf(centralDirOffset - 8L, 16L * 1024 * 1024)
                        ) {
                            val blockStart = centralDirOffset - blockSizeFooter - 8L
                            if (blockStart >= 0L) {
                                val header = ByteArray(8)
                                raf.seek(blockStart)
                                raf.readFully(header)
                                val blockSizeHeader = ByteBuffer.wrap(header)
                                    .order(ByteOrder.LITTLE_ENDIAN).long
                                if (blockSizeHeader == blockSizeFooter) {
                                    val pairsSize = (blockSizeFooter - 24L).toInt()
                                    val pairsBytes = ByteArray(pairsSize)
                                    raf.seek(blockStart + 8L)
                                    raf.readFully(pairsBytes)
                                    val pb = ByteBuffer.wrap(pairsBytes).order(ByteOrder.LITTLE_ENDIAN)
                                    while (pb.remaining() >= 12) {
                                        val entryLen = pb.long
                                        if (entryLen < 4L || entryLen > pb.remaining()) break
                                        val id = pb.int
                                        val valLen = (entryLen - 4L).toInt()
                                        if (id == APK_SIG_V2_ID || id == APK_SIG_V3_ID || id == APK_SIG_V31_ID) {
                                            val schemeBytes = ByteArray(valLen)
                                            pb.get(schemeBytes)
                                            extractV2V3Certificates(schemeBytes, certs)
                                        } else {
                                            pb.position(pb.position() + valLen)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } catch (_: Throwable) {}

        if (certs.isEmpty()) {
            try {
                ZipFile(apkFile).use { zip ->
                    val cf = CertificateFactory.getInstance("X.509")
                    val entries = zip.entries()
                    while (entries.hasMoreElements()) {
                        val entry = entries.nextElement()
                        val upper = entry.name.uppercase()
                        if (upper.startsWith("META-INF/") &&
                            (upper.endsWith(".RSA") || upper.endsWith(".DSA") || upper.endsWith(".EC"))
                        ) {
                            zip.getInputStream(entry).use { input ->
                                for (cert in cf.generateCertificates(input)) {
                                    if (cert is X509Certificate) {
                                        certs.add(sha256(cert.encoded))
                                    }
                                }
                            }
                        }
                    }
                }
            } catch (_: Throwable) {}
        }
        return certs
    }

    private fun extractV2V3Certificates(schemeBytes: ByteArray, out: MutableList<ByteArray>) {
        try {
            val sb = ByteBuffer.wrap(schemeBytes).order(ByteOrder.LITTLE_ENDIAN)
            if (sb.remaining() < 4) return
            val signersLen = sb.int
            if (signersLen <= 0 || signersLen > sb.remaining()) return
            val signersEnd = sb.position() + signersLen
            while (sb.position() + 4 <= signersEnd) {
                val signerLen = sb.int
                if (signerLen <= 0 || sb.position() + signerLen > signersEnd) break
                val signerEnd = sb.position() + signerLen

                if (sb.position() + 4 > signerEnd) break
                val signedDataLen = sb.int
                if (signedDataLen <= 0 || sb.position() + signedDataLen > signerEnd) break
                val signedDataEnd = sb.position() + signedDataLen

                if (sb.position() + 4 > signedDataEnd) break
                val digestsLen = sb.int
                if (digestsLen < 0 || sb.position() + digestsLen > signedDataEnd) break
                sb.position(sb.position() + digestsLen)

                if (sb.position() + 4 > signedDataEnd) break
                val certsLen = sb.int
                if (certsLen > 0 && sb.position() + certsLen <= signedDataEnd) {
                    val certsEnd = sb.position() + certsLen
                    while (sb.position() + 4 <= certsEnd) {
                        val certLen = sb.int
                        if (certLen <= 0 || sb.position() + certLen > certsEnd) break
                        val der = ByteArray(certLen)
                        sb.get(der)
                        out.add(sha256(der))
                    }
                }
                sb.position(signerEnd)
            }
        } catch (_: Throwable) {}
    }

    private val zipAuditStarted = AtomicBoolean(false)

    private fun scheduleZipEntryAudit(context: Context) {
        if (!zipAuditStarted.compareAndSet(false, true)) return
        val apkPath = context.packageCodePath ?: return
        val splitPaths = try {
            context.applicationInfo?.splitSourceDirs
                ?.filter { !it.isNullOrBlank() && it.endsWith(".apk", ignoreCase = true) }
                .orEmpty()
        } catch (_: Throwable) {
            emptyList()
        }
        val apkFiles = (listOf(apkPath) + splitPaths)
            .distinct()
            .map { File(it) }
            .filter { it.name.endsWith(".apk", ignoreCase = true) && it.exists() && it.canRead() }
        if (apkFiles.isEmpty()) return
        val isSplitInstall = splitPaths.isNotEmpty()
        Thread {
            try {
                val resHashes = mutableListOf<ByteArray>()
                for (apkFile in apkFiles) {
                    val seenEntries = HashSet<String>()
                    ZipFile(apkFile).use { zip ->
                        val entries = zip.entries()
                        while (entries.hasMoreElements()) {
                            val entry = entries.nextElement()
                            val rawName = entry.name
                            val lower = rawName.lowercase()
                            if (!seenEntries.add(rawName)) {
                                triggerFatalCrash("APK_DUPLICATE_ENTRY")
                            }
                            if (lower.contains("binmt") ||
                                lower.contains("mt_bin") ||
                                lower.contains("classes.dex.bak") ||
                                lower.contains("libmt.") ||
                                lower.contains("killerapplication") ||
                                lower.contains("signaturekiller") ||
                                lower.contains("frida") ||
                                lower.contains("xposed") ||
                                lower.endsWith("origin.apk") ||
                                lower.endsWith("original.apk")
                            ) {
                                triggerFatalCrash("APK_ZIP_INJECTION")
                            }
                            if (lower.startsWith("res/") &&
                                (lower.endsWith(".png") || lower.endsWith(".jpg")) &&
                                entry.size in 1L..3_000_000L
                            ) {
                                val bytes = zip.getInputStream(entry).use { it.readBytes() }
                                resHashes.add(sha256(bytes))
                            }
                        }
                    }
                }
                if (resHashes.isNotEmpty()) {
                    var matchedCount = 0
                    for ((seed, masked) in requiredApkLauncherIconHashes) {
                        if (resHashes.any { verifyBytesMask(it, seed, masked, stepMul = 41) }) {
                            matchedCount++
                        } else if (!isSplitInstall) {
                            triggerFatalCrash("APK_ICON_TAMPER")
                        }
                    }
                    if (isSplitInstall && matchedCount < 2) {
                        triggerFatalCrash("APK_ICON_TAMPER")
                    }
                }
            } catch (e: SecurityException) {
                throw e
            } catch (_: Throwable) {}
        }.apply {
            isDaemon = true
            start()
        }
    }

    private fun checkAssetsIntegrity(context: Context): Boolean {
        return try {
            val assetList = context.assets.list("") ?: return true
            for (item in assetList) {
                val lower = item.lowercase()
                if (lower == "origin.apk" ||
                    lower == "original.apk" ||
                    lower.contains("binmt") ||
                    lower.contains("killer") ||
                    lower.contains("signature")
                ) {
                    return false
                }
            }
            true
        } catch (_: Throwable) {
            true
        }
    }

    private fun checkBlockedClasses(): Boolean {
        for (className in blockedClasses) {
            try {
                Class.forName(className)
                return false
            } catch (_: ClassNotFoundException) {
                // Expected
            } catch (_: Throwable) {
                return false
            }
        }
        return true
    }

    private fun checkNativeMemoryHooks(): Boolean {
        return try {
            val maps = File("/proc/self/maps")
            if (!maps.exists() || !maps.canRead()) return true
            BufferedReader(FileReader(maps)).use { reader ->
                var line = reader.readLine()
                while (line != null) {
                    val lower = line.lowercase()
                    for (marker in blockedNativeMarkers) {
                        if (lower.contains(marker)) {
                            return false
                        }
                    }
                    line = reader.readLine()
                }
            }
            true
        } catch (_: Throwable) {
            true
        }
    }

    private fun checkManifestIntegrity(context: Context): Boolean {
        if (context.packageName != SecureVault.expectedPackageName) {
            return false
        }
        val appClassName = context.applicationContext?.javaClass?.name ?: context.javaClass.name
        if (appClassName != EXPECTED_APP_CLASS) {
            return false
        }
        val ai = try {
            context.applicationInfo
        } catch (_: Throwable) {
            return true
        }
        if (ai != null) {
            if (ai.nonLocalizedLabel != null) return false
            if (ai.labelRes != 0 && ai.labelRes != R.string.app_name) return false
            if (ai.icon != 0 && ai.icon != R.mipmap.ic_launcher) return false
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val factory = ai.appComponentFactory
                if (!factory.isNullOrEmpty() && factory != EXPECTED_APP_COMPONENT_FACTORY) {
                    return false
                }
            }
            if (!BuildConfig.DEBUG) {
                if ((ai.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) return false
                if ((ai.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0) return false
                if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) return false
            }
        }

        if (!BuildConfig.DEBUG) {
            try {
                val flags = PackageManager.GET_ACTIVITIES or
                    PackageManager.GET_SERVICES or
                    PackageManager.GET_RECEIVERS or
                    PackageManager.GET_PROVIDERS
                @Suppress("DEPRECATION")
                val pi = context.packageManager.getPackageInfo(context.packageName, flags)
                val declared = mutableListOf<String>()
                pi.activities?.forEach { declared.add(it.name) }
                pi.services?.forEach { declared.add(it.name) }
                pi.receivers?.forEach { declared.add(it.name) }
                pi.providers?.forEach { declared.add(it.name) }
                if (!declared.contains("com.example.MainActivity")) return false
                if (!declared.contains("com.example.service.FbLiteAccessibilityService")) return false
                if (declared.any { it !in allowedReleaseComponents }) return false
            } catch (_: Throwable) {}
        }
        return true
    }

    private fun checkResourcesStringsOnly(context: Context): Boolean {
        val resAppName = try {
            context.getString(R.string.app_name)
        } catch (_: Throwable) {
            return false
        }
        if (resAppName != SecureVault.expectedAppTitle) {
            return false
        }
        val accLabel = try {
            context.getString(R.string.accessibility_service_label)
        } catch (_: Throwable) {
            return false
        }
        if (!verifyStringHash(accLabel, expectedAccessibilityLabelDigest.first, expectedAccessibilityLabelDigest.second)) {
            return false
        }
        val accDesc = try {
            context.getString(R.string.accessibility_service_description)
        } catch (_: Throwable) {
            return false
        }
        if (!verifyStringHash(accDesc, expectedAccessibilityDescDigest.first, expectedAccessibilityDescDigest.second)) {
            return false
        }
        return true
    }

    private fun checkResourcesIntegrity(context: Context): Boolean {
        if (!checkResourcesStringsOnly(context)) {
            return false
        }
        val tv = TypedValue()
        for (resId in expectedDrawables) {
            try {
                context.resources.getValue(resId, tv, true)
                if (tv.string.isNullOrEmpty()) return false
            } catch (_: Throwable) {
                return false
            }
        }
        for ((resId, digestPair) in expectedDrawableContentDigests) {
            val (seed, masked) = digestPair
            try {
                val bytes = context.resources.openRawResource(resId).use { input ->
                    input.readBytes()
                }
                if (bytes.size < 64) {
                    return false
                }
                if (Build.FINGERPRINT == "robolectric") {
                    continue
                }
                val actualHash = sha256(bytes)
                if (!verifyBytesMask(actualHash, seed, masked, stepMul = 41)) {
                    return false
                }
            } catch (_: Throwable) {
                return false
            }
        }
        return true
    }

    fun isIntact(context: Context): Boolean {
        // 1. Manifest, Package Name, Application class, Flags & Component whitelist
        if (!checkManifestIntegrity(context)) {
            return false
        }

        // 2. Resource strings, drawables, & SHA-256 byte-exact photo/thumbnail verification
        if (!checkResourcesIntegrity(context)) {
            return false
        }

        // 3. Blocked hook / PMS-bypass classes & native /proc/self/maps hooks
        if (!checkBlockedClasses() || !checkNativeMemoryHooks()) {
            return false
        }

        // 4. Injected signature-killer assets check
        if (!checkAssetsIntegrity(context)) {
            return false
        }

        // 5. Signing certificate check (PackageManager + direct physical APK Signing Block v2/v3)
        val pmCerts = extractPmCertDigests(context)
        if (pmCerts.isNotEmpty() && pmCerts.none { isAuthorizedCertBytes(it) }) {
            return false
        }

        val apkPath = context.packageCodePath
        if (!apkPath.isNullOrBlank() && apkPath.endsWith(".apk", ignoreCase = true)) {
            val fileCerts = extractApkFileCertDigests(File(apkPath))
            if (fileCerts != null) {
                if (fileCerts.isEmpty() || fileCerts.none { isAuthorizedCertBytes(it) }) {
                    return false
                }
            }
        }

        // 6. Decrypted DEX string constant SHA-256 hash verification (all 23 Z.* entries)
        for ((stringSupplier, pair) in expectedStringDigests) {
            val (mseed, masked) = pair
            val value = try {
                stringSupplier()
            } catch (_: Throwable) {
                return false
            }
            if (!verifyStringHash(value, mseed, masked)) {
                return false
            }
        }

        // 7. Cryptographic SecureVault integrity verification (all 10 slots)
        if (!SecureVault.verifyVaultIntegrity()) {
            return false
        }

        // 8. Async full ZIP archive central-directory + 10 launcher PNG SHA-256 audit
        scheduleZipEntryAudit(context)

        return true
    }

    fun verifyQuickOrCrash(context: Context) {
        if (BuildConfig.DEBUG) return
        if (!checkManifestIntegrity(context)) {
            triggerFatalCrash("QUICK_MANIFEST")
        }
        if (!checkResourcesStringsOnly(context) || !SecureVault.verifyVaultIntegrity()) {
            triggerFatalCrash("QUICK_VAULT")
        }
        if (!checkBlockedClasses()) {
            triggerFatalCrash("QUICK_HOOK")
        }
        val pmCerts = extractPmCertDigests(context)
        if (pmCerts.isNotEmpty() && pmCerts.none { isAuthorizedCertBytes(it) }) {
            triggerFatalCrash("QUICK_CERT")
        }
    }

    fun verifyBackgroundArtifactsOrCrash(context: Context) {
        if (BuildConfig.DEBUG) return
        if (!checkManifestIntegrity(context)) {
            triggerFatalCrash("BG_MANIFEST")
        }
        if (!checkResourcesIntegrity(context)) {
            triggerFatalCrash("BG_RES")
        }
        if (!checkBlockedClasses() || !checkNativeMemoryHooks()) {
            triggerFatalCrash("BG_CLASS")
        }
        if (!checkAssetsIntegrity(context)) {
            triggerFatalCrash("BG_ASSETS")
        }
        val apkPath = context.packageCodePath
        if (!apkPath.isNullOrBlank() && apkPath.endsWith(".apk", ignoreCase = true)) {
            val fileCerts = extractApkFileCertDigests(File(apkPath))
            if (fileCerts != null && (fileCerts.isEmpty() || fileCerts.none { isAuthorizedCertBytes(it) })) {
                triggerFatalCrash("BG_APK_CERT")
            }
        }
        for ((stringSupplier, pair) in expectedStringDigests) {
            val (mseed, masked) = pair
            val value = try {
                stringSupplier()
            } catch (_: Throwable) {
                triggerFatalCrash("BG_STR_ERR")
            }
            if (!verifyStringHash(value, mseed, masked)) {
                triggerFatalCrash("BG_STR_HASH")
            }
        }
        scheduleZipEntryAudit(context)
    }

    fun verifyOrCrash(context: Context) {
        if (BuildConfig.DEBUG) return
        if (!isIntact(context)) {
            triggerFatalCrash("INTEGRITY_TAMPER_DETECTED")
        }
    }

    private fun triggerFatalCrash(reason: String): Nothing {
        try {
            Process.killProcess(Process.myPid())
        } catch (_: Throwable) {}
        try {
            Runtime.getRuntime().halt(1)
        } catch (_: Throwable) {}
        try {
            System.exit(1)
        } catch (_: Throwable) {}
        throw SecurityException("Fatal Integrity Violation: $reason")
    }
}
