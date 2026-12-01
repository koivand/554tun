plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.rtspcloak.client"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.rtspcloak.client"
        minSdk = 21
        targetSdk = 34
        versionCode = 1
        versionName = "1.0"
    }
    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    // AAR, собранный gomobile bind (положить в app/libs/cloaktun.aar)
    implementation(files("libs/cloaktun.aar"))
    implementation("androidx.core:core-ktx:1.13.1")
}
