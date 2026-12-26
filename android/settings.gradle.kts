// ANDROID-P2-08: official repositories first. Third-party Maven mirrors were removed instead of
// being trusted implicitly; every artifact is additionally pinned by gradle/verification-metadata.xml,
// so a mirror that serves a different jar/pom fails the build. If a mirror is ever re-added it must
// use exclusiveContent with a group whitelist, not a catch-all maven() entry.
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "vialync-android"
include(":app")
