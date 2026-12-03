pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
    }
}
rootProject.name = "recovery-cli-android"
include(":app")

// If this checkout sits on a network share (NFS/SMB/exFAT), the filesystem
// can auto-generate AppleDouble "._*" sidecar files for every file written
// into it, including compiled .class output, which R8 then chokes on when
// it tries to dex them ("Invalid classfile header" / "Unexpected class
// file name" errors mentioning "._" files). Building into the system temp
// directory instead sidesteps that regardless of where the checkout lives,
// and is a no-op cost-wise on a normal local disk (CI runners included).
gradle.beforeProject {
    val local = file(System.getProperty("java.io.tmpdir") + "/erase-tool-android-build/" +
        if (path == ":") "root-build" else path.trim(':').replace(":", "/") + "/build")
    layout.buildDirectory.set(local)
}
