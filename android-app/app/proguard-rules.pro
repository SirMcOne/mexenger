# JNA y UniFFI resuelven clases y campos por nombre.
-keep class com.sun.jna.** { *; }
-keep class * extends com.sun.jna.** { *; }
-keep class com.app.core.** { *; }
-dontwarn java.awt.**
