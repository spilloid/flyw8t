plugins {
    id("com.android.application") version "9.3.1"
}

val host = providers.gradleProperty("supportHost").get()
require(host.matches(Regex("[a-z0-9.-]+")) && host.contains('.'))
val alphaHost = "flywat.spillerstech.us"
val productionHost = "flyw8t.spillerstech.us"
val channel = providers.gradleProperty("supportChannel")
    .getOrElse(if (host == alphaHost) "alpha" else "production")
require(channel == "alpha" || channel == "production")
val alpha = channel == "alpha"
require(host != alphaHost || alpha)
require(host != productionHost || !alpha)
val supportName = if (alpha) "Flywat Support" else "Flyw8t Support"

android {
    namespace = "us.spillerstech.flywat.support"
    compileSdk = 36
    defaultConfig {
        applicationId = if (alpha) "us.spillerstech.flywat.support" else "us.spillerstech.flyw8t.support"
        minSdk = 29
        targetSdk = 36
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        versionCode = if (alpha) 3 else 5
        versionName = if (alpha) "0.1.2" else "0.5.0"
        manifestPlaceholders["supportName"] = supportName
        manifestPlaceholders["supportIcon"] = if (alpha) "@drawable/screen" else "@mipmap/lookout"
        buildConfigField("String", "ORIGIN", "\"https://$host\"")
        manifestPlaceholders["supportHost"] = host
    }
    if (!alpha) sourceSets.getByName("main").res.directories.add("src/flyw8t/res")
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
