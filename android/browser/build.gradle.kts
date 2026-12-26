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
        versionCode = 1
        versionName = "0.1.0"

        // Rust engine .so is built per ABI into src/main/jniLibs/<abi>/
        // by android/browser/build-rust.sh (see README.md).
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            // Release signing is Roshan-held (keystore never in repo).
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
dependencies {
}
