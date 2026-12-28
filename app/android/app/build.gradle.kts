import java.util.Properties

plugins {
    id("com.android.application")
    id("kotlin-android")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

// storeFile, storePassword, keyAlias and keyPassword; never committed.
val signing =
    Properties().apply {
        val file = rootProject.file("key.properties")
        if (file.exists()) file.inputStream().use { load(it) }
    }

val minimumSdk = 26

// Flutter passes the value of --target-platform. An ABI without the Flutter engine would only crash.
val targetPlatforms = providers.gradleProperty("target-platform").orNull?.split(',')
val abis =
    listOf(
            Triple("arm64-v8a", "android-arm64", "aarch64-linux-android"),
            Triple("x86_64", "android-x64", "x86_64-linux-android"),
        )
        .filter { (_, platform) -> targetPlatforms == null || platform in targetPlatforms }

android {
    namespace = "com.rainchan.simplevpn"
    compileSdk = 36
    // From r28 on, libraries support devices with 16 KB memory pages.
    ndkVersion = "29.0.14206865"

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    kotlinOptions {
        jvmTarget = JavaVersion.VERSION_11.toString()
    }

    buildFeatures {
        aidl = true
        buildConfig = true
    }

    defaultConfig {
        applicationId = "com.rainchan.simplevpn"
        minSdk = minimumSdk
        targetSdk = flutter.targetSdkVersion
        versionCode = flutter.versionCode
        versionName = flutter.versionName
        ndk {
            abiFilters += abis.map { (abi) -> abi }
        }
    }

    signingConfigs {
        if (!signing.isEmpty) {
            create("release") {
                storeFile = rootProject.file(signing.getProperty("storeFile"))
                storePassword = signing.getProperty("storePassword")
                keyAlias = signing.getProperty("keyAlias")
                keyPassword = signing.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            // Without key.properties the result is only good for testing.
            signingConfig = signingConfigs.findByName("release") ?: signingConfigs.getByName("debug")
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
}

flutter {
    source = "../.."
}

/** Builds the Rust core for one ABI and places it where the Android plugin looks for libraries. */
abstract class CargoBuild @Inject constructor(private val exec: ExecOperations, private val files: FileSystemOperations) :
    DefaultTask() {
    @get:Internal abstract val workspace: DirectoryProperty

    @get:Internal abstract val ndk: DirectoryProperty

    @get:Input abstract val abi: Property<String>

    @get:Input abstract val target: Property<String>

    @get:Input abstract val api: Property<Int>

    @get:OutputDirectory abstract val output: DirectoryProperty

    init {
        // Cargo knows best what is up to date.
        outputs.upToDateWhen { false }
    }

    @TaskAction
    fun build() {
        val os = System.getProperty("os.name").lowercase()
        val windows = os.contains("windows")
        val host = if (windows) "windows-x86_64" else if (os.contains("mac")) "darwin-x86_64" else "linux-x86_64"
        val script = if (windows) ".cmd" else ""
        val linker = ndk.file("toolchains/llvm/prebuilt/$host/bin/${target.get()}${api.get()}-clang$script").get()
        val variable = "CARGO_TARGET_${target.get().uppercase().replace('-', '_')}_LINKER"
        exec.exec {
            workingDir = workspace.get().asFile
            environment(variable, linker.asFile.path)
            commandLine("cargo", "build", "--release", "--locked", "-p", "tunnel-ffi", "--target", target.get())
        }
        files.copy {
            from(workspace.file("target/${target.get()}/release/libtunnel.so"))
            into(output.dir(abi.get()))
        }
    }
}

androidComponents {
    onVariants { variant ->
        for ((abiName, _, rustTarget) in abis) {
            val suffix = variant.name.replaceFirstChar(Char::uppercase) + abiName.replace("-", "").replace("_", "")
            val task =
                tasks.register<CargoBuild>("buildCore$suffix") {
                    workspace = rootProject.layout.projectDirectory.dir("../..")
                    ndk = sdkComponents.ndkDirectory
                    abi = abiName
                    target = rustTarget
                    api = minimumSdk
                }
            variant.sources.jniLibs?.addGeneratedSourceDirectory(task, CargoBuild::output)
        }
    }
}
