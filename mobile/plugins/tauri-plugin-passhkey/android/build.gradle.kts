import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "dev.passhkey.plugin"
    compileSdk = 37

    defaultConfig {
        minSdk = 31
        consumerProguardFiles("consumer-rules.pro")
        testApplicationId = "dev.passhkey.plugin.keystorebenchmark"
        testInstrumentationRunner = "dev.passhkey.plugin.KeystoreAesGcmBenchmark"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_17
    }
}

dependencies {
    testImplementation("junit:junit:4.13.2")

    implementation(project(":tauri-android"))
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")

    // FCM is optional and configured only at runtime after user opt-in.
    implementation(platform("com.google.firebase:firebase-bom:33.10.0"))
    implementation("com.google.firebase:firebase-messaging")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-play-services:1.9.0")

    // Pure-Java offline QR code scanner (zero native .so files -> 16KB compatible)
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
}

tasks.register<Exec>("verifyMergedReleaseManifest") {
    description = "Verify security invariants on the merged release AndroidManifest.xml."
    group = "verification"
    val defaultManifest = rootProject.layout.projectDirectory
        .file("app/build/intermediates/merged_manifests/release/processReleaseManifest/AndroidManifest.xml")
        .asFile
        .absolutePath
    val manifestPath = providers.gradleProperty("mergedManifest").orElse(defaultManifest)
    val script = layout.projectDirectory.file("../../../../scripts/verify_android_manifest.py").asFile
    commandLine("python3", script.absolutePath, manifestPath.get())
}
