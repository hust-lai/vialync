import java.security.MessageDigest

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.vialync.android"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.vialync.android"
        minSdk = 26
        targetSdk = 36
        versionCode = 5
        versionName = "0.1.4"

        // ANDROID-P2-09: core.aar is built only for android/arm64 + android/amd64 (see build-aar.ps1).
        // Declaring the ABIs makes the APK/AAB contents match what the native library actually provides, and
        // keeps 32-bit devices from installing a build that would crash when libgojni is loaded.
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }

        // ANDROID-P1-02: headless probe runs are driven from instrumentation instead of exported
        // activities (adb `am start` can no longer reach them).
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    // 正式发布签名由环境变量注入，避免把 keystore 路径或口令写入仓库。
    // 未设置时保持未签名构建，供 CI release gate 产出校验用 APK。
    signingConfigs {
        val releaseStorePath = System.getenv("VIALYNC_ANDROID_KEYSTORE")?.trim().orEmpty()
        val releaseStorePassword = System.getenv("VIALYNC_ANDROID_KEYSTORE_PASSWORD").orEmpty()
        if (releaseStorePath.isNotEmpty() && releaseStorePassword.isNotEmpty()) {
            create("release") {
                storeFile = file(releaseStorePath)
                storePassword = releaseStorePassword
                keyAlias = System.getenv("VIALYNC_ANDROID_KEY_ALIAS")?.trim()?.ifEmpty { "vialync" } ?: "vialync"
                keyPassword = System.getenv("VIALYNC_ANDROID_KEY_PASSWORD")?.takeIf { it.isNotEmpty() }
                    ?: releaseStorePassword
                enableV1Signing = false
                enableV2Signing = true
                enableV3Signing = true
                enableV4Signing = true
            }
        }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.findByName("release")
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
        freeCompilerArgs += listOf("-opt-in=androidx.compose.material3.ExperimentalMaterial3Api")
    }

    buildFeatures {
        aidl = true
        compose = true
        buildConfig = true
    }

    testOptions {
        // ANDROID-P2-03: downloader unit tests assert cleanup without an Android runtime; android.util.Log
        // calls in the tested code must be no-ops instead of "not mocked" exceptions.
        unitTests.isReturnDefaultValues = true
    }

    packaging {
        // gomobile aar: keep META-INF files as-is; exclude duplicate license noise.
        resources.excludes += setOf("META-INF/AL2.0", "META-INF/LGPL2.1")
    }
}

// ANDROID-P3-05: core.aar is a local, gitignored artifact outside Gradle's verification metadata.
// Verify its provenance manifest (sha256 written by build-aar.ps1) before any APK build. CI sets
// -Pvialync.requireAarManifest=true so a missing manifest is fatal there.
val verifyCoreAar = tasks.register("verifyCoreAar") {
    val aar = layout.projectDirectory.file("libs/core.aar").asFile
    val manifest = layout.projectDirectory.file("libs/core.aar.manifest.json").asFile
    val required = providers.gradleProperty("vialync.requireAarManifest")
        .map { it.toBoolean() }
        .getOrElse(false)
    doLast {
        if (!aar.isFile) throw GradleException("core.aar is missing; run android/build-aar.ps1 first")
        if (!manifest.isFile) {
            if (required) throw GradleException("core.aar.manifest.json is missing; AAR provenance is required")
            logger.warn("core.aar manifest missing; run build-aar.ps1 to record provenance")
            return@doLast
        }
        val expected = Regex("\"sha256\"\\s*:\\s*\"([0-9a-fA-F]{64})\"")
            .find(manifest.readText())?.groupValues?.get(1)
            ?: throw GradleException("core.aar manifest has no sha256")
        val actual = MessageDigest.getInstance("SHA-256")
            .digest(aar.readBytes())
            .joinToString("") { "%02x".format(it) }
        if (!expected.equals(actual, ignoreCase = true)) {
            throw GradleException("core.aar hash $actual does not match manifest $expected")
        }
    }
}
tasks.named("preBuild") { dependsOn(verifyCoreAar) }

dependencies {
    implementation(files("libs/core.aar"))

    implementation(platform("androidx.compose:compose-bom:2025.09.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui-tooling-preview")
    debugImplementation("androidx.compose.ui:ui-tooling")

    implementation("androidx.core:core-ktx:1.17.0")
    implementation("androidx.activity:activity-compose:1.11.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.9.4")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.4")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.9.4")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
}

// ANDROID-P2-08: lock every resolvable configuration. app/gradle.lockfile is committed; a version
// change outside the lockfile fails resolution until `--write-locks` is run deliberately.
dependencyLocking {
    lockAllConfigurations()
}
