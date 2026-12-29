import org.gradle.api.tasks.testing.logging.TestExceptionFormat

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

val repo: File = rootDir.parentFile
val abis = providers.gradleProperty("mx.abis").get().split(",")

android {
    namespace = "com.app"
    compileSdk = 36
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "com.app" // Provisional: no puede publicarse.
        minSdk = 28
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
        // JNA trae más arquitecturas; sin el núcleo, la app fallaría en ellas.
        ndk.abiFilters += abis
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        for ((field, key) in listOf(
            "PUSH_GATEWAY" to "mx.pushGateway", "FCM_PROJECT" to "mx.fcm.projectId", "FCM_APP" to "mx.fcm.appId",
            "FCM_KEY" to "mx.fcm.apiKey", "FCM_SENDER" to "mx.fcm.senderId",
        )) buildConfigField("String", field, "\"${providers.gradleProperty(key).getOrElse("")}\"")
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    for (s in listOf("test", "androidTest")) sourceSets[s].kotlin.srcDir("src/sharedTest/kotlin")
    testOptions.unitTests.isIncludeAndroidResources = true
    lint {
        warningsAsErrors = true
        // Las versiones se actualizan aparte, no al compilar.
        disable += setOf("GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion", "OldTargetApi")
        disable += "ChromeOsAbiSupport" // No sabe leer mx.abis, que incluye x86_64.
    }
}

kotlin { compilerOptions { jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17 } }

dependencies {
    implementation(platform(libs.compose.bom))
    implementation(libs.activity.compose)
    implementation(libs.compose.material3)
    implementation(libs.core.ktx)
    implementation(libs.coroutines.android)
    implementation(libs.firebase.messaging)
    implementation(libs.jna) { artifact { type = "aar" } }
    implementation(libs.lifecycle.compose)
    implementation(libs.lifecycle.process)
    implementation(libs.lifecycle.viewmodel)
    implementation(libs.qr)
    implementation(libs.unifiedpush)
    implementation(libs.work)
    testImplementation(kotlin("test-junit"))
    testImplementation(platform(libs.compose.bom))
    testImplementation(libs.test.compose)
    testImplementation(libs.test.robolectric)
    testImplementation(libs.test.work)
    debugImplementation(libs.test.manifest)
    androidTestImplementation(kotlin("test-junit"))
    androidTestImplementation(platform(libs.compose.bom))
    androidTestImplementation(libs.test.compose)
    androidTestImplementation(libs.test.runner)
    testImplementation(libs.jna) // En la JVM hace falta el .jar, no el .aar.
}

// ---- Núcleo en Rust ----

/** Compila la biblioteca nativa con cargo-ndk y la deja donde la recoge AGP. */
abstract class CargoNdk @Inject constructor(private val exec: ExecOperations) : DefaultTask() {
    @get:Internal abstract val repo: DirectoryProperty
    @get:Internal abstract val ndk: DirectoryProperty
    @get:Input abstract val abis: ListProperty<String>
    @get:Input abstract val release: Property<Boolean>
    @get:OutputDirectory abstract val out: DirectoryProperty

    @TaskAction
    fun build() {
        out.get().asFile.deleteRecursively()
        exec.exec {
            workingDir(repo)
            environment("ANDROID_NDK_HOME", ndk.get().asFile.path)
            commandLine(buildList {
                addAll(listOf("cargo", "ndk", "--platform", "28", "-o", out.get().asFile.path))
                this@CargoNdk.abis.get().forEach { addAll(listOf("-t", it)) }
                addAll(listOf("build", "-p", "core-ffi", "--lib", "--locked"))
                if (release.get()) add("--release")
            })
        }
    }
}

/** Genera el código Kotlin desde la biblioteca del host, que conserva los metadatos. */
abstract class Bindings @Inject constructor(private val exec: ExecOperations) : DefaultTask() {
    @get:Internal abstract val repo: DirectoryProperty
    @get:Internal abstract val lib: RegularFileProperty
    @get:OutputDirectory abstract val out: DirectoryProperty

    @TaskAction
    fun generate() {
        exec.exec {
            workingDir(repo)
            commandLine("cargo", "build", "-p", "core-ffi", "--features", "bindgen", "--locked")
        }
        out.get().asFile.deleteRecursively()
        exec.exec {
            workingDir(repo)
            commandLine(
                "cargo", "run", "-q", "-p", "core-ffi", "--features", "bindgen", "--locked", "--bin", "uniffi-bindgen", "--",
                "generate", "--library", lib.get().asFile.path, "--language", "kotlin", "--no-format",
                "--out-dir", out.get().asFile.path,
            )
        }
    }
}

val hostLib = File(repo, "target/debug/" + System.mapLibraryName("mexenger"))
val bindings = tasks.register<Bindings>("rustBindings") {
    this.repo = this@Build_gradle.repo
    lib = hostLib
    outputs.upToDateWhen { false } // Cargo decide si hay algo que compilar.
}

androidComponents {
    onVariants { v ->
        // El plugin de Kotlin también compila lo registrado como "java", y no lo de "kotlin".
        v.sources.java!!.addGeneratedSourceDirectory(bindings, Bindings::out)
        val native = tasks.register<CargoNdk>("cargoNdk${v.name.replaceFirstChar(Char::uppercase)}") {
            this.repo = this@Build_gradle.repo
            ndk = sdkComponents.ndkDirectory
            abis = this@Build_gradle.abis
            release = v.buildType == "release"
            outputs.upToDateWhen { false }
        }
        v.sources.jniLibs!!.addGeneratedSourceDirectory(native, CargoNdk::out)
    }
}

// Las pruebas ejecutan el núcleo nativo en el host contra un relay real.
val relayBin = layout.buildDirectory.file("relay")
val relay = tasks.register<Exec>("buildRelay") {
    workingDir(File(repo, "relay-go"))
    commandLine("go", "build", "-o", relayBin.get().asFile.path, "./cmd/relay")
}
tasks.withType<Test>().configureEach {
    dependsOn(relay, bindings)
    systemProperty("mx.relay", relayBin.get().asFile.path)
    systemProperty("jna.library.path", hostLib.parent)
    systemProperty("mx.shots", layout.buildDirectory.dir("shots").get().asFile.path)
    testLogging {
        events("passed", "failed")
        exceptionFormat = TestExceptionFormat.FULL
    }
}
