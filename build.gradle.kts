plugins {
    application
    id("org.openjfx.javafxplugin") version "0.1.0"
    jacoco
    id("com.gradleup.shadow") version "9.6.1"
    id("org.cyclonedx.bom") version "3.6.1"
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
    implementation("com.fasterxml.jackson.core:jackson-databind:2.23.0")
    implementation("org.yaml:snakeyaml:2.7")
    // Display-only decoding of Content-Encoding br / zstd, pure Java (Netty's codecs need brotli4j / zstd-jni natives)
    implementation("org.brotli:dec:0.1.2")
    implementation("io.airlift:aircompressor-v3:3.17")
    implementation("io.netty:netty-codec-http:4.2.22.Final")
    implementation("io.netty:netty-codec-http2:4.2.22.Final")
    // HttpProxyHandler / Socks5ProxyHandler (upstream proxy chaining) + netty-codec-socks transitively
    implementation("io.netty:netty-handler-proxy:4.2.22.Final")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.87")
    implementation("org.xerial:sqlite-jdbc:3.55.0.0")
    implementation("org.slf4j:slf4j-jdk14:2.0.20")

    testImplementation(platform("org.junit:junit-bom:6.1.3"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<JavaCompile> {
    options.release = 25
    options.encoding = "UTF-8"
}

// --sun-misc-unsafe-memory-access=allow silences JDK 25's JEP 498 warning from io.airlift:aircompressor-v3 (ZstdFrameDecompressor).
val jdk25JvmArgs = listOf("--enable-native-access=ALL-UNNAMED", "--sun-misc-unsafe-memory-access=allow")

// Full stack traces for failed tests, so a CI log shows the cause (for example which file a temp folder still holds).
tasks.withType<Test>().configureEach {
    testLogging {
        events(org.gradle.api.tasks.testing.logging.TestLogEvent.FAILED)
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
        showCauses = true
        showStackTraces = true
    }
}

tasks.test {
    // Headless JavaFX smoke tests (uiTest), performance tests (perfTest) and the 1 GiB streaming
    // test (streamingTest) run in their own tasks.
    useJUnitPlatform { excludeTags("ui", "perf", "large-body") }
    jvmArgs(jdk25JvmArgs)
    finalizedBy(tasks.jacocoTestReport)
}

jacoco {
    toolVersion = "0.8.16"
}

tasks.jacocoTestReport {
    dependsOn(tasks.test)
    reports {
        xml.required = true
        html.required = true
        csv.required = true
    }
}

// UI smoke tests: run real JavaFX on the built-in headless Glass platform (no display needed).
// user.home is isolated so the tests never touch the real ~/.harpoon folder or the user's Preferences.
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

// Performance and UI-stall smoke/benchmark tests for large projects.
// Results are written to build/reports/perf.txt.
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

// Standalone remote OOB collector for a VPS: only the collector's classes and BouncyCastle,
// no JavaFX or Netty, so it runs on a headless server with a plain `java -jar`.
val oobCollectorJar by tasks.registering(com.github.jengelman.gradle.plugins.shadow.tasks.ShadowJar::class) {
    group = "build"
    description = "Builds build/libs/harpoon-oob-collector.jar (java -jar, no UI dependencies)"
    archiveBaseName.set("harpoon-oob-collector")
    archiveClassifier.set("")
    archiveVersion.set("")
    from(sourceSets["main"].output) {
        include(
            "com/harpoon/OobServerMain*.class",
            "com/harpoon/core/Oob*.class",
            "com/harpoon/core/PrivateFiles*.class",
            "com/harpoon/core/Scope.class",
            "com/harpoon/core/Scope$*.class",
        )
        exclude("com/harpoon/core/OobApiKeyStore*.class")
    }
    configurations = listOf(project.configurations.runtimeClasspath.get())
    dependencies {
        include { it.moduleGroup == "org.bouncycastle" }
    }
    exclude("META-INF/*.SF", "META-INF/*.DSA", "META-INF/*.RSA", "META-INF/*.EC", "module-info.class",
        "META-INF/versions/*/module-info.class")
    manifest {
        attributes("Main-Class" to "com.harpoon.OobServerMain")
    }
}

tasks.assemble {
    dependsOn(oobCollectorJar)
}

tasks.register<JavaExec>("core") {
    group = "application"
    description = "Runs the proxy without the UI (127.0.0.1:18080)"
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
// native installer for the host OS: .deb on Linux, .dmg on macOS, .msi on Windows (the .msi needs
// the WiX Toolset on PATH). The release workflow builds all three on GitHub-hosted runners; the
// installers are unsigned, so Gatekeeper and SmartScreen warn on first launch.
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
        isWin -> "msi"
        osName.contains("mac") || osName.contains("darwin") -> "dmg"
        else -> "deb"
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
    // Platform-specific flags: jpackage rejects the options of other package types. Only Linux takes
    // a PNG icon; macOS needs .icns and Windows .ico, which are not in the repository yet.
    when (packageType) {
        "deb" -> baseArgs += listOf(
            "--icon", file("src/main/resources/icon.png").absolutePath,
            "--linux-shortcut",
            "--linux-menu-group", "Network",
            "--linux-deb-maintainer", "48492511+yasinkaratoprak@users.noreply.github.com"
        )
        "msi" -> baseArgs += listOf(
            "--win-menu",
            "--win-menu-group", "Harpoon",
            "--win-shortcut",
            "--win-dir-chooser"
        )
        "dmg" -> baseArgs += listOf("--mac-package-identifier", "com.harpoon")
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

// Prints the project version; the release workflow checks it against the pushed tag.
// The version shown in exports and project archives comes from here, not from string literals in the code.
tasks.processResources {
    val appVersion = project.version.toString()
    inputs.property("appVersion", appVersion)
    filesMatching("com/harpoon/version.properties") {
        expand("version" to appVersion)
    }
}

tasks.register("printVersion") {
    group = "help"
    description = "Prints the project version"
    val v = project.version.toString()
    doLast { println(v) }
}
