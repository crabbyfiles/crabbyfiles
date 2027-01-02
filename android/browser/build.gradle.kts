plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.crabbyfiles.browser"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.crabbyfiles.browser"
        minSdk = 26
        targetSdk = 34
        versionCode = 13
        versionName = "0.5.7"

        // Rust engine .so is built per ABI into src/main/jniLibs/<abi>/
        // by android/browser/build-rust.sh (see README.md).
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            // Release signing is maintainer-held (keystore never in repo).
            // F-Droid builds from source and signs with its own key;
            // direct APKs are signed locally with the release key.
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

// Deliberately no third-party dependencies: framework Activity and
// Material theme, Material You dynamic colors from the platform,
// HttpURLConnection for fetch, Rust (JNI) for parsing. No WebView.
// The Kotlin standard library is the one exception and must be
// explicit: a manually packaged 0.3.0 APK whose dex omitted it
// crashed on every launch with NoClassDefFoundError
// kotlin.jvm.internal.Intrinsics (Razr, 2026-12-30). Any manual
// (non-Gradle) packaging must likewise dex kotlin-stdlib.jar and
// verify the dex contains kotlin/jvm/internal/Intrinsics.
dependencies {
    implementation(kotlin("stdlib"))
}

// The Rust engine .so must exist before packaging: a fresh
// assembleDebug without build-rust.sh must fail loudly instead of
// silently shipping an engineless APK (F-Droid path included).
val checkRustEngine by tasks.registering {
    description = "Fail if the Rust engine .so is missing for any ABI."
    doLast {
        listOf("arm64-v8a", "x86_64").forEach { abi ->
            val so = file("src/main/jniLibs/$abi/libcrabby_browser_jni.so")
            if (!so.isFile || so.length() == 0L) {
                throw GradleException(
                    "Rust engine missing: ${so.path}. Run " +
                        "android/browser/build-rust.sh first (needs " +
                        "ANDROID_NDK_HOME and the Android Rust targets)."
                )
            }
        }
    }
}
tasks.named("preBuild") { dependsOn(checkRustEngine) }
