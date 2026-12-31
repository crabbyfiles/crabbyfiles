# JNI entry points are looked up by name; keep them if minify is enabled.
-keep class com.crabbyfiles.browser.NativeEngine { native <methods>; }
-keepclasseswithmembernames class * { native <methods>; }
