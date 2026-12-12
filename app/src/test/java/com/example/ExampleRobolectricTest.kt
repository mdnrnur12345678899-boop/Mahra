package com.example

import android.app.Application
import android.content.Context
import android.content.ContextWrapper
import android.content.pm.PackageInfo
import android.content.pm.Signature
import android.content.res.Resources
import androidx.test.core.app.ApplicationProvider
import com.example.data.IntegrityGuard
import com.example.security.vault.SecureVault
import kotlinx.coroutines.launch
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ExampleRobolectricTest {

    @Test
    fun `genuine app identity and resources pass IntegrityGuard`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        assertEquals("com.rc.tools.rctools", context.packageName)
        assertEquals("RCcreateFB", context.getString(R.string.app_name))
        assertEquals("com.example.App", context.applicationContext.javaClass.name)
        assertTrue("SecureVault must pass integrity", SecureVault.verifyVaultIntegrity())
        assertTrue(
            "Firebase RTDB URL must match secure vault",
            SecureVault.firebaseRtdbUrl.startsWith("https://")
        )
        assertTrue("Genuine app context must pass IntegrityGuard", IntegrityGuard.isIntact(context))
    }

    @Test
    fun `tampered packageName fails IntegrityGuard`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val tampered = object : ContextWrapper(context) {
            override fun getPackageName(): String = "com.fake.clone"
        }
        assertFalse(IntegrityGuard.isIntact(tampered))
    }

    @Test
    fun `tampered Application class fails IntegrityGuard`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val fakeKillerApp = Application()
        val tampered = object : ContextWrapper(context) {
            override fun getApplicationContext(): Context = fakeKillerApp
        }
        assertFalse(IntegrityGuard.isIntact(tampered))
    }

    @Test
    fun `tampered app_name string fails IntegrityGuard`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val origRes = context.resources
        @Suppress("DEPRECATION")
        val fakeRes = object : Resources(origRes.assets, origRes.displayMetrics, origRes.configuration) {
            override fun getString(id: Int): String {
                if (id == R.string.app_name) return "N"
                return origRes.getString(id)
            }
        }
        val tampered = object : ContextWrapper(context) {
            override fun getResources(): Resources = fakeRes
        }
        assertFalse(IntegrityGuard.isIntact(tampered))
    }

    @Test
    fun `tampered accessibility_service_label string fails IntegrityGuard`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val origRes = context.resources
        @Suppress("DEPRECATION")
        val fakeRes = object : Resources(origRes.assets, origRes.displayMetrics, origRes.configuration) {
            override fun getString(id: Int): String {
                if (id == R.string.accessibility_service_label) return "Tampered Service"
                return origRes.getString(id)
            }
        }
        val tampered = object : ContextWrapper(context) {
            override fun getResources(): Resources = fakeRes
        }
        assertFalse(IntegrityGuard.isIntact(tampered))
    }

    @Test
    fun `tampered profile photo or launcher art resource bytes fail IntegrityGuard`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val origRes = context.resources
        @Suppress("DEPRECATION")
        val fakeRes = object : Resources(origRes.assets, origRes.displayMetrics, origRes.configuration) {
            override fun openRawResource(id: Int): java.io.InputStream {
                if (id == R.drawable.img_pp_female_1_1796293753944 || id == R.drawable.ic_launcher_art_1796287939474) {
                    return java.io.ByteArrayInputStream(byteArrayOf(0x01, 0x02, 0x03, 0x04))
                }
                return origRes.openRawResource(id)
            }
        }
        val tampered = object : ContextWrapper(context) {
            override fun getResources(): Resources = fakeRes
        }
        assertFalse(IntegrityGuard.isIntact(tampered))
    }

    @Test
    fun `tampered manifest ApplicationInfo label fails IntegrityGuard`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val fakeAi = android.content.pm.ApplicationInfo(context.applicationInfo).apply {
            nonLocalizedLabel = "ClonedApp"
        }
        val tampered = object : ContextWrapper(context) {
            override fun getApplicationInfo(): android.content.pm.ApplicationInfo = fakeAi
        }
        assertFalse(IntegrityGuard.isIntact(tampered))
    }

    @Test
    @Config(sdk = [27])
    fun `tampered signing certificate fails IntegrityGuard`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val shadowPm = Shadows.shadowOf(context.packageManager)
        @Suppress("DEPRECATION")
        val pi = PackageInfo().apply {
            packageName = context.packageName
            signatures = arrayOf(Signature(ByteArray(256) { 0x42 }))
        }
        shadowPm.installPackage(pi)
        assertFalse(IntegrityGuard.isIntact(context))
    }

    @Test
    fun `unsigned or tampered physical apk fails IntegrityGuard`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val fakeApk = File(context.cacheDir, "tampered_test.apk")
        ZipOutputStream(FileOutputStream(fakeApk)).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write("tampered".toByteArray())
            zos.closeEntry()
        }
        val tampered = object : ContextWrapper(context) {
            override fun getPackageCodePath(): String = fakeApk.absolutePath
        }
        assertFalse(IntegrityGuard.isIntact(tampered))
        fakeApk.delete()
    }

    @Test
    fun `MainViewModel and MainActivity create cleanly without crashing`() {
        val app = ApplicationProvider.getApplicationContext<App>()
        val vm = com.example.viewmodel.MainViewModel(app)
        assertNotNull(vm)
        val controller = Robolectric.buildActivity(MainActivity::class.java).create()
        val activity = controller.get()
        assertNotNull(activity)
        assertFalse(activity.isFinishing)
    }

    @Test
    fun `device identity never changes except via manual menu rotation`() {
        val app = ApplicationProvider.getApplicationContext<App>()
        val vm1 = com.example.viewmodel.MainViewModel(app)
        waitUntilPrefsLoaded(vm1)
        val initialId = vm1.uiState.value.currentDeviceId
        assertTrue(initialId.isNotEmpty())

        // Recreating ViewModel (app restart) must keep exact same device ID
        val vm2 = com.example.viewmodel.MainViewModel(app)
        waitUntilPrefsLoaded(vm2)
        assertEquals(initialId, vm2.uiState.value.currentDeviceId)

        // Delete session button must NOT rotate device ID
        vm2.onDeleteSessionClick()
        assertEquals(initialId, vm2.uiState.value.currentDeviceId)

        // Only explicit Menu action rotates device ID
        vm2.rotateDeviceIdentityManually()
        assertTrue(vm2.uiState.value.currentDeviceId.isNotEmpty())
        assertFalse(vm2.uiState.value.currentDeviceId == initialId)
    }

    @Test
    fun `real phone device mode disables spoof script and switches cleanly`() {
        val app = ApplicationProvider.getApplicationContext<App>()
        val vm = com.example.viewmodel.MainViewModel(app)
        waitUntilPrefsLoaded(vm)

        vm.setUseRealDeviceIdentity(false)
        assertFalse(vm.uiState.value.useRealDeviceIdentity)
        assertTrue(vm.getCurrentDeviceSpoofScript().isNotEmpty())

        vm.setUseRealDeviceIdentity(true)
        assertTrue(vm.uiState.value.useRealDeviceIdentity)
        assertEquals("", vm.getCurrentDeviceSpoofScript())

        // Delete session preserves Real Phone mode rather than silently disabling or rotating it
        vm.onDeleteSessionClick()
        assertTrue(vm.uiState.value.useRealDeviceIdentity)
        assertEquals("", vm.getCurrentDeviceSpoofScript())
    }

    @Test
    fun `S-Cookie locks first UID cookie while B-Cookie tracks live current state cookie`() {
        val app = ApplicationProvider.getApplicationContext<App>()
        val vm = com.example.viewmodel.MainViewModel(app)
        waitUntilPrefsLoaded(vm)

        val firstUidCookies = "datr=D111; sb=S111; c_user=1000111222; xs=XS_FIRST"
        val updatedStateCookies = "datr=D222; sb=S222; c_user=1000111222; xs=XS_LATEST; fr=FR_NEW"

        // S-Cookie mode: first UID cookie stays final (and selection shows no toast)
        org.robolectric.shadows.ShadowLooper.idleMainLooper()
        val toastCountBeforeS = org.robolectric.shadows.ShadowToast.shownToastCount()
        vm.setCookieCaptureMode("S")
        org.robolectric.shadows.ShadowLooper.idleMainLooper()
        assertEquals(toastCountBeforeS, org.robolectric.shadows.ShadowToast.shownToastCount())

        vm.checkCookiesForFirstUid(firstUidCookies)
        assertEquals("1000111222", vm.uiState.value.capturedUid)
        val lockedFirst = vm.uiState.value.capturedCookie
        assertTrue(lockedFirst.contains("xs=XS_FIRST"))

        vm.checkCookiesForFirstUid(updatedStateCookies)
        assertEquals(lockedFirst, vm.uiState.value.capturedCookie)
        vm.onCookiesClick(updatedStateCookies)
        val clipboard = app.getSystemService(Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
        assertEquals(lockedFirst, clipboard.primaryClip?.getItemAt(0)?.text?.toString())

        // B-Cookie mode: live current state cookie is always final (and selection shows no toast)
        org.robolectric.shadows.ShadowLooper.idleMainLooper()
        val toastCountBeforeB = org.robolectric.shadows.ShadowToast.shownToastCount()
        vm.setCookieCaptureMode("B")
        org.robolectric.shadows.ShadowLooper.idleMainLooper()
        assertEquals(toastCountBeforeB, org.robolectric.shadows.ShadowToast.shownToastCount())
        vm.checkCookiesForFirstUid(updatedStateCookies)
        assertTrue(vm.uiState.value.capturedCookie.contains("xs=XS_LATEST"))
        assertTrue(vm.uiState.value.capturedCookie.contains("fr=FR_NEW"))

        val thirdStateCookies = "datr=D333; sb=S333; c_user=1000999888; xs=XS_CURRENT"
        vm.onCookiesClick(thirdStateCookies)
        val copiedLatest = clipboard.primaryClip?.getItemAt(0)?.text?.toString().orEmpty()
        assertTrue(copiedLatest.contains("c_user=1000999888"))
        assertTrue(copiedLatest.contains("xs=XS_CURRENT"))
    }

    @Test
    fun `OtpManager pending OTP auto-copies reliably on MainActivity`() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).create()
        val activity = controller.get()
        com.example.data.OtpManager.setPendingAutoCopyOtp(activity, "482910")
        assertEquals("482910", com.example.data.OtpManager.peekPendingAutoCopyOtp(activity))

        activity.tryAutoCopyPendingOtp(delayRetryOnNoFocus = false)
        val clipboard = activity.getSystemService(Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
        assertEquals("482910", clipboard.primaryClip?.getItemAt(0)?.text?.toString())
        assertEquals(null, com.example.data.OtpManager.peekPendingAutoCopyOtp(activity))
    }

    @Test
    fun `proxy parser handles multiple formats country prefixes colons in password and batch import`() {
        val p1 = com.example.data.AppProxyEngine.parseProxyString("US|198.51.100.10:8080:alice:sec:ret99")
        assertNotNull(p1)
        assertEquals("US", p1!!.countryCode)
        assertEquals("198.51.100.10", p1.host)
        assertEquals(8080, p1.port)
        assertEquals("alice", p1.username)
        assertEquals("sec:ret99", p1.password)

        val p2 = com.example.data.AppProxyEngine.parseProxyString("[UK] http://203.0.113.5:3128@bob:pass123")
        assertNotNull(p2)
        assertEquals("GB", p2!!.countryCode)
        assertEquals(com.example.data.ProxyProtocol.HTTP, p2.protocol)
        assertEquals("203.0.113.5", p2.host)
        assertEquals(3128, p2.port)
        assertEquals("bob", p2.username)
        assertEquals("pass123", p2.password)

        val p3 = com.example.data.AppProxyEngine.parseProxyString("socks5://user1:pass1@10.20.30.40:1080 BD")
        assertNotNull(p3)
        assertEquals("BD", p3!!.countryCode)
        assertEquals(com.example.data.ProxyProtocol.SOCKS5, p3.protocol)
        assertEquals("10.20.30.40", p3.host)
        assertEquals(1080, p3.port)

        val batch = com.example.data.AppProxyEngine.parseProxyBatch(
            "US|1.1.1.1:8000:u1:p1\nGB|2.2.2.2:9000:u2:p2\n3.3.3.3:1080",
            fallbackProtocol = com.example.data.ProxyProtocol.SOCKS5,
            defaultCountryCode = "IN"
        )
        assertEquals(3, batch.size)
        assertEquals("US", batch[0].countryCode)
        assertEquals("GB", batch[1].countryCode)
        assertEquals("IN", batch[2].countryCode)
    }

    @Test
    fun `auto country proxy toggle persists ON and OFF and batch save stores all country profiles`() {
        val app = ApplicationProvider.getApplicationContext<App>()
        val vm = com.example.viewmodel.MainViewModel(app)
        waitUntilPrefsLoaded(vm)

        vm.toggleAutoCountryProxy(false)
        assertFalse(com.example.data.AppProxyEngine.runtimeState.value.autoCountryProxyEnabled)

        vm.toggleAutoCountryProxy(true)
        assertTrue(com.example.data.AppProxyEngine.runtimeState.value.autoCountryProxyEnabled)

        val batch = com.example.data.AppProxyEngine.parseProxyBatch(
            "US|198.51.100.11:8080:u1:p1\nBD|198.51.100.12:8080:u2:p2"
        )
        vm.saveAppProxyProfilesBatch(batch)
        val saved = com.example.data.AppProxyEngine.runtimeState.value.savedProfiles
        assertTrue(saved.any { it.countryCode == "US" && it.host == "198.51.100.11" })
        assertTrue(saved.any { it.countryCode == "BD" && it.host == "198.51.100.12" })
    }

    @Test
    fun `FB button targets limited reg url directly and avoids mbasic selector`() {
        val app = ApplicationProvider.getApplicationContext<App>()
        val vm = com.example.viewmodel.MainViewModel(app)
        waitUntilPrefsLoaded(vm)

        vm.savePassword("StrongPass@123", isRandom = false, useDate = false, dateSuffix = "")
        val emitted = mutableListOf<com.example.viewmodel.WebCommand>()
        val collectJob = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.Unconfined).launch {
            vm.webCommands.collect { emitted.add(it) }
        }
        try {
            vm.onFbButtonClick()
            assertTrue(vm.uiState.value.isFbAutomationFlowActive)
            assertFalse(vm.uiState.value.isTwoFaTabOpen)
            val loadCmd = emitted.filterIsInstance<com.example.viewmodel.WebCommand.LoadMainUrl>().lastOrNull()
            assertNotNull(loadCmd)
            assertTrue(loadCmd!!.url.startsWith("https://limited.facebook.com/reg/?locale="))

            val script = vm.buildFbAutomationScript()
            assertFalse(script.contains("'a[href*=\"mbasic_registration\"]'"))
            assertTrue(script.contains("https://limited.facebook.com/reg/?locale="))

            // Switching to mbasic or 2FA deactivates FB limited enforcement
            vm.onMbasicClick()
            assertFalse(vm.uiState.value.isFbAutomationFlowActive)

            vm.onFbButtonClick()
            assertTrue(vm.uiState.value.isFbAutomationFlowActive)
            vm.on2FaTabClick()
            assertFalse(vm.uiState.value.isFbAutomationFlowActive)
            assertTrue(vm.uiState.value.isTwoFaTabOpen)
        } finally {
            collectJob.cancel()
        }
    }

    private fun waitUntilPrefsLoaded(vm: com.example.viewmodel.MainViewModel) {
        val deadline = System.currentTimeMillis() + 5000L
        while (!vm.uiState.value.isInitialPrefsLoaded && System.currentTimeMillis() < deadline) {
            Thread.sleep(15L)
        }
        assertTrue("Initial prefs must finish loading", vm.uiState.value.isInitialPrefsLoaded)
    }
}
