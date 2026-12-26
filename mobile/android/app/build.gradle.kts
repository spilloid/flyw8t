plugins {
    id("com.android.application") version "9.3.1"
}

val host = providers.gradleProperty("supportHost").get()
require(host.matches(Regex("[a-z0-9.-]+")) && host.contains('.'))

android {
    namespace = "us.spillerstech.flywat.support"
    compileSdk = 36
    defaultConfig {
        applicationId = "us.spillerstech.flywat.support"
        minSdk = 29
        targetSdk = 36
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        versionCode = 2
        versionName = "0.1.1"
        buildConfigField("String", "ORIGIN", "\"https://$host\"")
        manifestPlaceholders["supportHost"] = host
    }
    buildFeatures { buildConfig = true }
    buildTypes {
        release { ndk { abiFilters += "arm64-v8a" } }
        debug {
            applicationIdSuffix = ".debug"
            ndk { abiFilters += "x86_64" }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation("io.github.webrtc-sdk:android:150.7871.10")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
}
