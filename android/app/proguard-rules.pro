# R8 rules for the LSPosed module APK.
#
# The libxposed/api entry contract requires the module class to keep a
# public no-arg constructor and the resource file to be rewritten if the
# class is renamed; both rules below encode that contract. No source text
# was copied from third-party documentation: the rules are written from the
# API's runtime contract (libxposed/api is Apache-2.0; see LICENSE).

# The API annotation package is compileOnly and absent at runtime.
-dontwarn io.github.libxposed.annotation.**

# Keep the XposedModule subclass entry point and its public no-arg ctor.
-keep,allowoptimization,allowobfuscation public class * extends io.github.libxposed.api.XposedModule {
    public <init>();
}

# If R8 renames the module class, update the framework's init list to match.
-adaptresourcefilecontents META-INF/xposed/java_init.list

# JNI callbacks on NativeBridge are resolved by name from native code.
-keepclasseswithmembernames class io.github.yukarikaname.aptxforge.NativeBridge {
    native <methods>;
}

# Rust JNI exports in libaptxforge_enc.so bind to EncoderBridge by name.
-keepclasseswithmembernames class io.github.yukarikaname.aptxforge.EncoderBridge {
    native <methods>;
}
