// Native side of the aptXL Xposed module (JNI bridge).
//
// Skeleton only: proves the library ships inside the module APK, loads in the
// com.android.bluetooth process and answers the Kotlin entry point. The codec
// table hooks (pattern-scanned, per Android/Bluetooth stack build) and the
// encoder JNI entry points are installed here in later sessions — see
// android/README.md, "Per-OEM hook-target research plan".

#include <jni.h>

#include <android/log.h>

namespace {

constexpr const char *kTag = "aptXL-native";
constexpr const char *kBanner =
        "aptxforge-native 0.1.0 (hook layer: scaffold, 0 sites installed)";

}  // namespace

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void * /*reserved*/) {
    JNIEnv *env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6) != JNI_OK) {
        return -1;
    }
    __android_log_print(ANDROID_LOG_INFO, kTag, "JNI_OnLoad (aptxforge-native 0.1.0)");
    return JNI_VERSION_1_6;
}

extern "C" JNIEXPORT jstring JNICALL
Java_io_github_yukarikaname_aptxforge_NativeBridge_probe(JNIEnv *env, jclass /*clazz*/) {
    return env->NewStringUTF(kBanner);
}
