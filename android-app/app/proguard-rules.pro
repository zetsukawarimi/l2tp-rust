# Keep JNI entry points so R8/proguard do not rename them.
-keepclasseswithmembernames class * {
    native <methods>;
}