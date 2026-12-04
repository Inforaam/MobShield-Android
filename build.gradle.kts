import com.vanniktech.maven.publish.MavenPublishBaseExtension
import io.gitlab.arturbosch.detekt.Detekt
import io.gitlab.arturbosch.detekt.DetektCreateBaselineTask
import org.jetbrains.kotlin.gradle.dsl.KotlinProjectExtension
import org.jetbrains.kotlin.gradle.dsl.KotlinVersion
import org.jetbrains.kotlin.gradle.tasks.KotlinCompilationTask

plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.detekt) apply false
    alias(libs.plugins.ktlint) apply false
    alias(libs.plugins.maven.publish) apply false
    alias(libs.plugins.nexus.publish)
}

val isJitPackBuild =
    System.getenv("JITPACK") == "true" ||
        findProperty("jitpack") == "true"

// JitPack: publish only the fat umbrella AAR (all classes inside). Maven Central: all modules.
val publishableAndroidModules =
    if (isJitPackBuild) {
        setOf("mobshield")
    } else {
        setOf(
            "mobshield",
            "mobshield-core",
            "mobshield-detect-root",
            "mobshield-detect-hooks",
            "mobshield-detect-debugger",
            "mobshield-detect-environment",
            "mobshield-detect-integrity",
        )
    }

tasks.register("jitpackPublish") {
    group = "publishing"
    description = "Build fat MobShield AAR and publish for JitPack"
    dependsOn(
        ":mobshield:mergeReleaseFatAar",
        ":mobshield:publishMavenPublicationToMavenLocal",
    )
}

// Detekt infers JVM target from the running JDK; pin to project target so JDK 21+ local installs still build.
subprojects {
    tasks.withType<Detekt>().configureEach {
        jvmTarget = "17"
    }
    tasks.withType<DetektCreateBaselineTask>().configureEach {
        jvmTarget = "17"
    }
}

// JitPack: set ORG_GRADLE_PROJECT_GROUP in jitpack.yml to com.github.<user>.<repo>
// so transitive module coordinates resolve from the same JitPack publication.
val mobshieldGroup: String = findProperty("GROUP") as String? ?: "io.github.inforaam"
val mobshieldVersion: String =
    // Prefer explicit Gradle property (used by Maven Central CI).
    findProperty("VERSION_NAME") as String?
        // Fall back to repo-local default.
        ?: findProperty("mobshield.version") as String?
        // Allow JitPack to inject a version from its VERSION env var (e.g. tag).
        ?: System.getenv("VERSION")?.removePrefix("v")
        // Final fallback for local development.
        ?: "0.0.0-SNAPSHOT"

subprojects {
    if (name !in publishableAndroidModules) {
        return@subprojects
    }

    // Apps that use MobShield read its Kotlin metadata and resolve its kotlin-stdlib with their own Kotlin
    // compiler, which reads metadata up to one version newer than itself. Compiling the published modules
    // at 2.2 keeps them usable from Kotlin 2.1, the floor that kotlinx-coroutines already sets.
    tasks.withType<KotlinCompilationTask<*>>().configureEach {
        compilerOptions {
            languageVersion.set(KotlinVersion.KOTLIN_2_2)
            apiVersion.set(KotlinVersion.KOTLIN_2_2)
        }
    }
    plugins.withId("com.android.library") {
        extensions.configure<KotlinProjectExtension> {
            coreLibrariesVersion = rootProject.libs.versions.kotlinStdlibForConsumers.get()
        }
    }

    pluginManager.apply(rootProject.libs.plugins.maven.publish.get().pluginId)

    val artifactId = name
    group = mobshieldGroup
    version = mobshieldVersion

    extensions.configure<MavenPublishBaseExtension> {
        coordinates(mobshieldGroup, artifactId, mobshieldVersion)

        pom {
            name.set("MobShield $artifactId")
            description.set("MobShield mobile RASP library: $artifactId")
            inceptionYear.set("2025")
            url.set("https://github.com/nandee-ai/MobShield-Android")
            licenses {
                license {
                    name.set("Apache License, Version 2.0")
                    url.set("https://www.apache.org/licenses/LICENSE-2.0")
                    distribution.set("repo")
                }
            }
            developers {
                developer {
                    id.set("nandee-ai")
                    name.set("MobShield Contributors")
                    url.set("https://github.com/nandee-ai")
                }
            }
            scm {
                connection.set("scm:git:git://github.com/nandee-ai/MobShield-Android.git")
                developerConnection.set("scm:git:ssh://git@github.com/nandee-ai/MobShield-Android.git")
                url.set("https://github.com/nandee-ai/MobShield-Android/tree/main")
            }
        }

        // Deployments wait in the Central Portal for a manual "Publish" until a first release has been checked.
        publishToMavenCentral(automaticRelease = false)
        if (hasSigningCredentials()) {
            signAllPublications()
        }
    }
}

fun hasSigningCredentials(): Boolean {
    val props = listOf(
        "signingInMemoryKey",
        "signing.keyId",
        "SIGNING_KEY",
    )
    return props.any { rootProject.findProperty(it) != null || System.getenv(it) != null }
}

nexusPublishing {
    repositories {
        sonatype {
            nexusUrl.set(uri("https://ossrh-staging-api.central.sonatype.com/service/local/"))
            snapshotRepositoryUrl.set(uri("https://central.sonatype.com/repository/maven-snapshots/"))
        }
    }
}

tasks.register("clean", Delete::class) {
    delete(rootProject.layout.buildDirectory)
}
