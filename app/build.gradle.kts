plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// Numéro de version : fourni par GitHub Actions (CFC_BUILD = numéro du build + 100).
val cfcBuild = (System.getenv("CFC_BUILD") ?: "7").toInt()
val keystoreFile = System.getenv("CFC_KEYSTORE")?.let { file(it) }
val signingPassword = System.getenv("CFC_SIGNING_PASSWORD")

android {
    namespace = "sn.cfc.sunuguard"
    compileSdk = 34

    defaultConfig {
        applicationId = "sn.cfc.sunuguard"
        minSdk = 24
        targetSdk = 34
        versionCode = cfcBuild
        versionName = "0.8.$cfcBuild"

        // Serveur CFC Sécurité (Supabase : télécommande, communauté) et dépôt des versions (GitHub). Clés publiques par conception.
        buildConfigField("String", "SUPABASE_URL", "\"https://wdegjktpyhygoaadomdu.supabase.co\"")
        buildConfigField("String", "SUPABASE_KEY", "\"sb_publishable_AB1wxc-dKga_AvS939fMpA_kgvckTbi\"")
        buildConfigField("String", "UPDATE_REPO", "\"serigneabdouabdou-maker/cfc-shield\"")
    }

    signingConfigs {
        create("cfc") {
            if (keystoreFile != null && keystoreFile.exists() && signingPassword != null) {
                storeFile = keystoreFile
                storePassword = signingPassword
                keyAlias = "cfc-shield"
                keyPassword = signingPassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            // Clé officielle CFC si disponible ; sinon clé de test (versions refusées par le système de mise à jour).
            signingConfig = if (keystoreFile != null && keystoreFile.exists() && signingPassword != null)
                signingConfigs.getByName("cfc") else signingConfigs.getByName("debug")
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
        buildConfig = true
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

    // Tests automatiques (exécutés par GitHub Actions avant chaque compilation de l'APK)
    testImplementation("junit:junit:4.13.2")
}
