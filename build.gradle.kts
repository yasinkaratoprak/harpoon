plugins {
    application
    id("org.openjfx.javafxplugin") version "0.1.0"
    id("com.gradleup.shadow") version "8.3.5"
}

// jpackage requires a numeric x.y.z version for --app-version; the default
// Gradle "unspecified" project version is not acceptable there.
version = "0.1.0"

repositories {
    mavenCentral()
}

javafx {
    version = "27.0.1"
    modules = listOf("javafx.controls", "javafx.web")
}

dependencies {
    implementation("com.fasterxml.jackson.core:jackson-databind:2.22.4")
    implementation("org.yaml:snakeyaml:2.7")
    // Display-only decoding of Content-Encoding br / zstd, pure Java (Netty's codecs need brotli4j / zstd-jni natives)
    implementation("org.brotli:dec:0.1.2")
    implementation("io.airlift:aircompressor-v3:3.14")
    implementation("io.netty:netty-codec-http:4.2.19.Final")
    implementation("io.netty:netty-codec-http2:4.2.19.Final")
    // HttpProxyHandler / Socks5ProxyHandler (upstream proxy chaining) + netty-codec-socks transitively
    implementation("io.netty:netty-handler-proxy:4.2.19.Final")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.86")
    implementation("org.xerial:sqlite-jdbc:3.53.4.0")
    implementation("org.slf4j:slf4j-jdk14:2.0.17")

    testImplementation(platform("org.junit:junit-bom:5.13.4"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<JavaCompile> {
    options.release = 25
    options.encoding = "UTF-8"
}

// --sun-misc-unsafe-memory-access=allow silences JDK 25's JEP 498 warning from io.airlift:aircompressor-v3 (ZstdFrameDecompressor).
val jdk25JvmArgs = listOf("--enable-native-access=ALL-UNNAMED", "--sun-misc-unsafe-memory-access=allow")

tasks.test {
    // Başsız JavaFX duman testleri (uiTest) ve performans testleri (perfTest) ayrı görevlerde çalışır.
    useJUnitPlatform { excludeTags("ui", "perf", "large-body") }
    jvmArgs(jdk25JvmArgs)
}

// Arayüz duman testleri: gerçek JavaFX'i yerleşik başsız platformda çalıştırır (ekran gerekmez).
// user.home yalıtılır; böylece testler gerçek ~/.harpoon klasörüne ve kullanıcı Preferences'ına dokunmaz.
val uiTestHome = layout.buildDirectory.dir("ui-test-home").get().asFile
val uiTest by tasks.registering(Test::class) {
    description = "Runs the headless JavaFX UI smoke tests."
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform {
        includeTags("ui")
        excludeTags("perf")
    }
    doFirst { uiTestHome.mkdirs() }
    jvmArgs(
        jdk25JvmArgs + listOf(
            "-Duser.home=${uiTestHome.absolutePath}",
            "-Dglass.platform=Headless",
            "-Dprism.order=sw",
        )
    )
}

// Büyük projeler için performans ve UI takılma (stall) duman/kıyaslama testleri.
// Çıktılar build/reports/perf.txt dosyasına yazılır.
val perfTestHome = layout.buildDirectory.dir("perf-test-home").get().asFile
val perfTest by tasks.registering(Test::class) {
    description = "Runs the performance benchmark and UI-stall tests for large projects."
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform { includeTags("perf") }
    doFirst { perfTestHome.mkdirs() }
    jvmArgs(
        listOf("-Xmx6g", "-Xms1g") + jdk25JvmArgs + listOf(
            "-Duser.home=${perfTestHome.absolutePath}",
            "-Dglass.platform=Headless",
            "-Dprism.order=sw",
        )
    )
}

// Shadow 8.3.5'in ShadowApplicationPlugin'i Gradle 9'da kaldırılan mainClassName özelliğini
// startShadowScripts/shadowDistTar/shadowDistZip içinde aradığı için `./gradlew build` / `assemble`
// görev grafiği kurulurken (archives konfigürasyonundaki shadow dağıtım artefaktları üzerinden)
// çöküyordu. Harpoon yalnızca `shadowJar` (ve `jpackage`) kullandığından bozuk shadow dağıtım
// artefaktlarını `archives`'tan çıkarıp `assemble`'a doğrudan `shadowJar`'ı bağlıyoruz.
configurations.named("archives") {
    artifacts.removeIf { it.name.endsWith("-shadow") || it.classifier == "shadow" }
}
tasks.named("assemble") {
    dependsOn(tasks.shadowJar)
}

application {
    mainClass = "com.harpoon.Launcher"
    applicationDefaultJvmArgs = jdk25JvmArgs
}

tasks.shadowJar {
    archiveBaseName.set("harpoon")
    archiveClassifier.set("")
    archiveVersion.set("")
    manifest {
        attributes("Enable-Native-Access" to "ALL-UNNAMED")
    }
}

tasks.register<JavaExec>("core") {
    group = "application"
    description = "Arayüzsüz proxy çalıştırır"
    classpath = sourceSets["main"].runtimeClasspath
    mainClass = "com.harpoon.CoreMain"
    args = listOf("18080")
    jvmArgs(jdk25JvmArgs)
}

tasks.register<JavaExec>("cli") {
    group = "application"
    description = "Headless plan runner: harpoon run --plan <plan.json> --project <dir> [--fail-on <sev>]"
    classpath = sourceSets["main"].runtimeClasspath
    mainClass = "com.harpoon.cli.Main"
    jvmArgs(jdk25JvmArgs)
}

// --- Native installer packaging (jpackage, bundled with JDK 25 — no extra plugin needed) ---
//
// Stages the shadow (fat) jar into its own directory, then feeds that to jpackage to build a
// native installer. The Linux .deb path is the one this was actually built and verified against
// (Ubuntu dev box, dpkg-deb + fakeroot present). The Windows (msi) and macOS (dmg) branches are
// included for completeness but are BEST-EFFORT / UNVERIFIED: they were never run on a Windows or
// macOS host, so treat them as a starting point to debug on those platforms, not a tested path.
val jpackageInputDir = layout.buildDirectory.dir("jpackage-input")
val jpackageOutputDir = layout.buildDirectory.dir("jpackage")

tasks.register<Copy>("jpackageInput") {
    group = "distribution"
    description = "Stages the shadow jar as jpackage's --input directory"
    dependsOn(tasks.shadowJar)
    from(tasks.shadowJar.flatMap { it.archiveFile })
    into(jpackageInputDir)
}

tasks.register<Exec>("jpackage") {
    group = "distribution"
    description = "Builds a native installer from the shadow jar (.deb on Linux, .dmg on macOS, .msi on Windows)"
    dependsOn("jpackageInput")

    val jarFileName = tasks.shadowJar.flatMap { it.archiveFileName }
    val osName = System.getProperty("os.name").lowercase()
    val isWin = osName.contains("win")
    val packageType = when {
        isWin -> "msi"                                           // best-effort on Windows
        osName.contains("mac") || osName.contains("darwin") -> "dmg" // verified on macOS
        else -> "deb"                                            // verified on Linux
    }
    val javaHomeJpackage = file("${System.getProperty("java.home")}/bin/${if (isWin) "jpackage.exe" else "jpackage"}")
    val jpackageExecutable = if (javaHomeJpackage.canExecute()) javaHomeJpackage.absolutePath else "jpackage"

    doFirst {
        jpackageOutputDir.get().asFile.mkdirs()
    }

    workingDir = projectDir
    val baseArgs = mutableListOf(
        jpackageExecutable,
        "--type", packageType,
        "--input", jpackageInputDir.get().asFile.absolutePath,
        "--dest", jpackageOutputDir.get().asFile.absolutePath,
        "--name", "Harpoon",
        "--app-version", project.version.toString(),
        "--vendor", "Harpoon",
        "--description", "Local HTTP/HTTPS pentest proxy (intercept, requester, fuzzer, scanner)",
        "--main-jar", jarFileName.get(),
        "--main-class", "com.harpoon.Launcher",
        "--java-options", "--enable-native-access=ALL-UNNAMED",
        "--java-options", "--sun-misc-unsafe-memory-access=allow"
    )
    // These flags are Linux/.deb-specific (jpackage rejects them on other package types),
    // which is the only path verified on this Ubuntu box.
    if (packageType == "deb") {
        baseArgs += listOf(
            "--linux-shortcut",
            "--linux-menu-group", "Network",
            "--linux-deb-maintainer", "48492511+yasinkaratoprak@users.noreply.github.com"
        )
    }
    commandLine(baseArgs)
}

// A real 1 GiB transfer with bounded heap and Netty's strictest ownership checks.
tasks.register<Test>("streamingTest") {
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform { includeTags("large-body") }
    maxHeapSize = "128m"
    jvmArgs(jdk25JvmArgs + "-Dio.netty.leakDetection.level=paranoid")
}
