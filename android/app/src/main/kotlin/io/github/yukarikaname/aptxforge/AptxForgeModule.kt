package io.github.yukarikaname.aptxforge

import android.util.Log
import io.github.libxposed.api.XposedModule
import io.github.libxposed.api.XposedModuleInterface.ModuleLoadedParam
import io.github.libxposed.api.XposedModuleInterface.PackageReadyParam

/**
 * aptXL — LSPosed module entry point.
 *
 * The framework instantiates this class once per module generation in every
 * process in scope (`META-INF/xposed/scope.list`: `com.android.bluetooth`).
 *
 * Primary hook surface (Android / AOSP Fluoride Java layer, resolved by
 * class + method name, no pinned addresses):
 *
 *   `AdapterService.isSplitA2DPSourceAPTXADAPTIVE()` -> always `true`
 *   `AdapterProperties.isSplitA2DPSourceAPTXADAPTIVE()` -> always `true`
 *   `Vendor.getA2apOffloadCapability()` -> ensure token `aptxadaptiver2`
 *
 * Evidence (alioth `Bluetooth.apk` dex, 2026-12-27):
 *   - `A2dpCodecConfig.assignCodecConfigPriorities()` enables the Adaptive
 *     source priority only when `isSplitA2DPSourceAPTXADAPTIVE()` is true AND
 *     the offload capability string contains `aptxadaptiver2`; otherwise it
 *     logs "Disable Aptx Adaptive. Entry not present in offload property"
 *     and sets the priority to -1.
 *   - `Vendor.init()` fills `a2dpOffloadCap` from native
 *     `getA2apOffloadCapabilityNative()` (the `persist.bluetooth.a2dp_offload.cap`
 *     property, which lacks adaptive on this MIUI build).
 *   - `AdapterProperties.updateSocFeatureSupport(byte[])` sets the boolean
 *     from `byte[2] & 0x40` of the add-on features VSC response.
 *
 * There is no QTI-specific native hook here. The `libbluetooth_qti.so`
 * gate (pattern-scanned, two-sided) is only a fallback adapter for firmware
 * that bypasses these Java methods.
 */
class AptxForgeModule : XposedModule() {

    override fun onModuleLoaded(param: ModuleLoadedParam) {
        log(Log.INFO, TAG, "loaded: process=${param.processName} systemServer=${param.isSystemServer}")
        log(Log.INFO, TAG, "framework=$frameworkName($frameworkVersionCode) api=$apiVersion")

        if (param.processName != BT_PROCESS) {
            // scope.list is static, so this should not happen; stay silent if it does.
            return
        }

        val native = NativeBridge.load()
        if (native != null) {
            log(Log.INFO, TAG, "native bridge: $native")
        } else {
            log(Log.WARN, TAG, "native bridge unavailable — only Java-layer hooks would work")
        }

        val encoder = EncoderBridge.load()
        if (encoder != null) {
            log(Log.INFO, TAG, "encoder bridge: $encoder")
        } else {
            log(Log.WARN, TAG, "encoder bridge unavailable — hook-only mode")
        }
    }

    override fun onPackageReady(param: PackageReadyParam) {
        if (param.packageName != BT_PROCESS) {
            return
        }
        log(Log.INFO, TAG, "package ready: ${param.packageName}")
        val installed = installJavaHooks(param.classLoader)
        log(Log.INFO, TAG, "Java hooks installed: $installed/3")
    }

    /**
     * Install the AOSP/Fluoride Java-layer gate hooks against the target's
     * class loader. Every site is optional: a missing class or method is
     * logged and skipped so a firmware without that exact name degrades
     * instead of crashing the Bluetooth process.
     */
    private fun installJavaHooks(cl: ClassLoader): Int {
        var n = 0
        if (hookReturnTrue(
                cl,
                "com.android.bluetooth.btservice.AdapterService",
                "isSplitA2DPSourceAPTXADAPTIVE",
            )
        ) {
            n++
        }
        if (hookReturnTrue(
                cl,
                "com.android.bluetooth.btservice.AdapterProperties",
                "isSplitA2DPSourceAPTXADAPTIVE",
            )
        ) {
            n++
        }
        if (hookOffloadCapability(cl)) {
            n++
        }
        return n
    }

    /** Hook a no-arg boolean method to always return `true`. */
    private fun hookReturnTrue(cl: ClassLoader, className: String, methodName: String): Boolean {
        return try {
            val cls = Class.forName(className, false, cl)
            val method = cls.getDeclaredMethod(methodName)
            hook(method).intercept { _ -> true }
            log(Log.INFO, TAG, "hooked $className.$methodName() -> true")
            true
        } catch (t: Throwable) {
            log(Log.WARN, TAG, "skip $className.$methodName(): ${t.javaClass.simpleName}: ${t.message}")
            false
        }
    }

    /**
     * Hook `Vendor.getA2apOffloadCapability()` to guarantee the
     * `aptxadaptiver2` token is present in the returned capability string.
     */
    private fun hookOffloadCapability(cl: ClassLoader): Boolean {
        return try {
            val cls = Class.forName("com.android.bluetooth.btservice.Vendor", false, cl)
            val method = cls.getDeclaredMethod("getA2apOffloadCapability")
            hook(method).intercept { chain ->
                val orig = chain.proceed() as? String
                if (orig.isNullOrEmpty()) {
                    ADAPTIVE_TOKEN
                } else if (orig.contains(ADAPTIVE_TOKEN)) {
                    orig
                } else {
                    "$orig-$ADAPTIVE_TOKEN"
                }
            }
            log(Log.INFO, TAG, "hooked com.android.bluetooth.btservice.Vendor.getA2apOffloadCapability() -> +$ADAPTIVE_TOKEN")
            true
        } catch (t: Throwable) {
            log(Log.WARN, TAG, "skip Vendor.getA2apOffloadCapability(): ${t.javaClass.simpleName}: ${t.message}")
            false
        }
    }

    companion object {
        private const val TAG = "aptXL"
        private const val BT_PROCESS = "com.android.bluetooth"
        private const val ADAPTIVE_TOKEN = "aptxadaptiver2"
    }
}
