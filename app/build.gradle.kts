plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val leafLockSigningEnv = listOf(
    "LEAFLOCK_KEYSTORE_FILE",
    "LEAFLOCK_KEYSTORE_PASSWORD",
    "LEAFLOCK_KEY_ALIAS",
    "LEAFLOCK_KEY_PASSWORD",
).associateWith { System.getenv(it) }

val leafLockSigningValues = leafLockSigningEnv.values
val leafLockSigningConfigured = leafLockSigningValues.all { !it.isNullOrBlank() }
val leafLockSigningPartiallyConfigured =
    leafLockSigningValues.any { !it.isNullOrBlank() } && !leafLockSigningConfigured

if (leafLockSigningPartiallyConfigured) {
    throw GradleException(
        "LeafLock Release signing is partially configured. Provide all four LEAFLOCK_* environment variables or none."
    )
}

android {
    namespace = "com.leafvibe.leaflock"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.leafvibe.leaflock"
        minSdk = 26
        targetSdk = 35
        versionCode = 2
        versionName = "0.2.0"
    }

    signingConfigs {
        if (leafLockSigningConfigured) {
            create("releaseStable") {
                storeFile = file(leafLockSigningEnv.getValue("LEAFLOCK_KEYSTORE_FILE")!!)
                storePassword = leafLockSigningEnv.getValue("LEAFLOCK_KEYSTORE_PASSWORD")
                keyAlias = leafLockSigningEnv.getValue("LEAFLOCK_KEY_ALIAS")
                keyPassword = leafLockSigningEnv.getValue("LEAFLOCK_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            if (leafLockSigningConfigured) {
                signingConfig = signingConfigs.getByName("releaseStable")
            }
            // Sans les quatre variables d'environnement, la Release reste explicitement non signée.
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
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.activity:activity-compose:1.10.0")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    debugImplementation("androidx.compose.ui:ui-tooling")
    debugImplementation("androidx.compose.ui:ui-tooling-preview")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
