plugins {
    id("com.android.application")
}

android {
    namespace = "com.recoverycli"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.recoverycli"
        // createInsecureL2capChannel requires API 29.
        minSdk = 29
        targetSdk = 34
        versionCode = 1
        versionName = "1.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

