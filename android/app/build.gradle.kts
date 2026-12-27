plugins {
  alias(libs.plugins.android.application)
}

android {
  namespace = "io.github.yukarikaname.aptxforge"
  compileSdk = 36
  ndkVersion = "29.0.14206865"

  defaultConfig {
    applicationId = "io.github.yukarikaname.aptxforge"
    minSdk = 26
    targetSdk = 36
    versionCode = 1
    versionName = "0.1.0"

    // Hook targets are 64-bit Bluetooth stack processes (Snapdragon / Exynos / MTK).
    ndk {
      abiFilters += "arm64-v8a"
    }
    externalNativeBuild {
      cmake {
        arguments += listOf("-DANDROID_STL=c++_static")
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
    }
  }

  externalNativeBuild {
    cmake {
      path = file("src/main/cpp/CMakeLists.txt")
      version = "3.22.1+"
    }
  }

  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
  }

  buildFeatures {
    buildConfig = false
  }

  lint {
    abortOnError = true
    checkReleaseBuilds = false
  }
}

kotlin {
  jvmToolchain(17)
}

dependencies {
  // Supplied by the Xposed framework at runtime — must NOT be packaged into the APK.
  compileOnly(libs.libxposed.api)
}
