// TrajectDB Edge Android Library (AAR) Gradle Manifest.
//
// Build native shared libraries into `src/main/jniLibs/<abi>/libtrajectdb.so` via:
//   ./scripts/build_edge_targets.sh android
// Supported Android ABIs: arm64-v8a, armeabi-v7a, x86_64.

plugins {
    id("com.android.library") version "8.5.2"
    id("org.jetbrains.kotlin.android") version "1.9.25"
    id("maven-publish")
}

group = "io.trajectdb"
version = "1.4.0"

android {
    namespace = "io.trajectdb.edge"
    compileSdk = 34

    defaultConfig {
        minSdk = 24
        consumerProguardFiles("consumer-rules.pro")

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    sourceSets {
        getByName("main") {
            kotlin.srcDirs(".")
            jniLibs.srcDirs("src/main/jniLibs")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

dependencies {
    api("net.java.dev.jna:jna:5.14.0@aar")
}

afterEvaluate {
    publishing {
        publications {
            create<MavenPublication>("release") {
                from(components["release"])
                groupId = "io.trajectdb"
                artifactId = "trajectdb-edge-android"
                version = project.version.toString()
            }
        }
    }
}
