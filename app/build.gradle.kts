plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "sn.cfc.sunuguard"
    compileSdk = 34

    defaultConfig {
        applicationId = "sn.cfc.sunuguard"
        minSdk = 24
        targetSdk = 34
        versionCode = 6
        versionName = "0.6-lab"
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
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
    }
    composeOptions {
        kotlinCompilerExtensionVersion = "1.5.14"
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")

    // Interface moderne : Jetpack Compose + Material 3
    implementation(platform("androidx.compose:compose-bom:2024.06.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.activity:activity-compose:1.9.0")

    // Analyse des numéros (pays, type de ligne) — Google libphonenumber, Apache 2.0
    implementation("com.googlecode.libphonenumber:libphonenumber:8.13.50")
    // Verrouillage de CFC-Shield (empreinte, visage, code) — AndroidX Biometric
    implementation("androidx.biometric:biometric:1.1.0")
}
