# BouncyCastle's JCA provider registers algorithm implementations by name, so R8 cannot discover all of the
# Ed25519/X25519 classes by static analysis. Keep the provider and its implementation packages when a consumer
# enables code shrinking. Without this, Ed25519 can disappear from a release APK.
-keep class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**
