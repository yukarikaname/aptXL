package io.github.yukarikaname.aptxforge

import android.util.Log
import io.github.libxposed.api.XposedModule
import io.github.libxposed.api.XposedModuleInterface.ModuleLoadedParam

/**
 * aptX Forge — LSPosed module entry point.
 *
 * The framework instantiates this class once per module generation in every
 * process in scope (`META-INF/xposed/scope.list`: `com.android.bluetooth`).
 * Nothing is hooked yet: this is the scaffold that proves the module loads,
 * talks to the modern Xposed API and loads its native bridge.
 *
 * Planned hook layers (see `android/README.md`):
 *   1. Java layer — codec capability lists / offload lists in the Bluetooth app.
 *   2. Native layer — the codec-table walk in `libbluetooth_jni.so`
 *      (or `libbluetooth_qti.so` on QTI builds), located by runtime
 *      pattern scans, never by pinned offsets.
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

        // No hook sites are installed yet. The first real session installs:
        //   hook(<codec table method>).intercept { chain -> ... }
        // on the Java side and the pattern-scanned native hooks behind
        // NativeBridge. Both are deliberately absent until a real stack
        // library is in hand (see README "Per-OEM hook-target research plan").
        log(Log.INFO, TAG, "scaffold only — 0 hook sites installed")
    }

    companion object {
        private const val TAG = "aptXL"
        private const val BT_PROCESS = "com.android.bluetooth"
    }
}
