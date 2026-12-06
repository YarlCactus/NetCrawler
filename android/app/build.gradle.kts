plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.chaquopy)
}

android {
    namespace = "org.netcrawler.app"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "org.netcrawler.app"
        minSdk = 26
        targetSdk = 37
        versionCode = 30100
        versionName = "3.1.0"
        // Python 3.14 n'existe qu'en 64 bits (téléphones arm64, émulateurs x86_64)
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
    }

    buildTypes {
        release {
            optimization { enable = false }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    buildFeatures {
        compose = true
    }
}

// Le moteur Python (../../netcrawler) est copié tel quel dans l'APK, sans l'interface web ni les caches
val pySrc = layout.buildDirectory.dir("generated/netcrawler-py")
val syncPython = tasks.register<Sync>("syncNetcrawlerPython") {
    from(rootProject.file("../netcrawler")) {
        exclude("**/__pycache__/**", "web/static/**")
    }
    into(pySrc.map { it.dir("netcrawler") })
}
tasks.named("preBuild") { dependsOn(syncPython) }
tasks.matching { it.name.startsWith("merge") && it.name.endsWith("PythonSources") }
    .configureEach { dependsOn(syncPython) }

chaquopy {
    defaultConfig {
        version = "3.14"
    }
    sourceSets {
        getByName("main") {
            srcDir(pySrc)
        }
    }
}

dependencies {
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    debugImplementation(libs.androidx.compose.ui.tooling)
}
