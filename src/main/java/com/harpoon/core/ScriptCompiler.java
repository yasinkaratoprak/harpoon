package com.harpoon.core;

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.StandardLocation;
import javax.tools.ToolProvider;

import java.io.File;
import java.io.IOException;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Kullanıcının yazdığı tek bir .java dosyasını çalışma anında, {@code javax.tools.ToolProvider}
 * sistem derleyicisiyle geçici bir dizine derleyip bir {@link URLClassLoader} ile yükleyen ve
 * örnekleyen yardımcı sınıf.
 *
 * <p>ÖNEMLİ GÜVEN SINIRI: Burada derlenip yüklenen kod SANDBOX'SIZ çalışır — uygulamanın geri
 * kalanıyla AYNI JVM güven seviyesindedir (tam dosya sistemi erişimi, ağ erişimi, {@code
 * Runtime.exec}, yansıma ile her şeye erişim vb. dahil). Bu bir "eklenti güvenliği"/izolasyon
 * mekanizması DEĞİLDİR; yalnızca kendi yazdığın ya da tamamen güvendiğin bir .java dosyasını
 * derleyip yükle. Başka birinden aldığın bir eklenti dosyasını buradan yüklemek, o kodu doğrudan
 * Harpoon'ın kendisiymiş gibi (aynı yetkilerle) çalıştırmakla aynı şeydir.
 */
public final class ScriptCompiler {

    /** İsteğe bağlı paket bildirimini yakalar: {@code package a.b.c;} (basit regex; gerçek bir
     *  Java ayrıştırıcısı değildir — ör. bir yorum satırındaki metni de eşleştirebilir). */
    private static final Pattern PACKAGE_PATTERN = Pattern.compile("package\\s+([\\w.]+)\\s*;");

    /** HarpoonExtension'ı implemente eden public üst düzey sınıfı yakalar. Aynı şekilde basit bir
     *  kaynak taramasıdır, tam bir derleyici/ayrıştırıcı değildir. */
    private static final Pattern EXTENSION_CLASS_PATTERN = Pattern.compile(
            "public\\s+(?:final\\s+)?class\\s+(\\w+)[^{]*\\bimplements\\b[^{]*\\bHarpoonExtension(?:V2)?\\b");

    private ScriptCompiler() {
    }

    /**
     * Verilen .java dosyasını derler, yükler ve HarpoonExtension'ı implemente eden sınıfı örnekleyip
     * döner. Dosyada paket bildirimi ({@code package ...;}) yoksa default package'ta derlenir;
     * varsa bildirilen pakete göre derlenir. Dosyada HarpoonExtension'ı implemente eden tam olarak
     * bir public üst düzey sınıf bulunmalı ve bu sınıfın parametresiz bir constructor'ı olmalıdır.
     *
     * @throws IllegalStateException    sistemde Java derleyicisi yoksa (yalnızca JRE kuruluysa)
     * @throws IllegalArgumentException eklenti sınıfı bulunamazsa/birden fazlaysa, derleme
     *                                   başarısız olursa (mesaj derleyici diagnostics çıktısını
     *                                   içerir) ya da sınıf örneklenemezse
     */
    public static HarpoonExtension compileAndLoad(Path javaFile) throws Exception {
        Object instance = compileAndLoadAny(javaFile);
        if (!(instance instanceof HarpoonExtension ext)) {
            throw new IllegalArgumentException("Class " + instance.getClass().getName() + " does not implement the "
                    + "HarpoonExtension interface.");
        }
        return ext;
    }

    /**
     * Like {@link #compileAndLoad} but also accepts a class implementing {@link HarpoonExtensionV2}; the result is
     * an instance of one of the two interfaces.
     */
    public static Object compileAndLoadAny(Path javaFile) throws Exception {
        return compileAndLoadAny(javaFile, Files.readString(javaFile, StandardCharsets.UTF_8));
    }

    /**
     * As {@link #compileAndLoadAny(Path)}, but compiles {@code source} instead of reading the file again: a caller
     * that hashed the file's bytes for an approval compiles exactly the bytes it hashed.
     */
    public static Object compileAndLoadAny(Path javaFile, String source) throws Exception {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            throw new IllegalStateException("System Java compiler not found "
                    + "(ToolProvider.getSystemJavaCompiler() returned null). Make sure you are running Harpoon "
                    + "with a full JDK — extensions cannot be compiled in a JRE-only environment.");
        }

        String packageName = null;
        Matcher pkgMatcher = PACKAGE_PATTERN.matcher(source);
        if (pkgMatcher.find()) {
            packageName = pkgMatcher.group(1);
        }

        String className = null;
        int matchCount = 0;
        Matcher classMatcher = EXTENSION_CLASS_PATTERN.matcher(source);
        while (classMatcher.find()) {
            matchCount++;
            className = classMatcher.group(1);
        }
        if (matchCount == 0) {
            throw new IllegalArgumentException("No public class implementing the HarpoonExtension interface was "
                    + "found in the file. The class definition should look like: "
                    + "\"public class ExtensionName implements HarpoonExtension { ... }\"");
        }
        if (matchCount > 1) {
            throw new IllegalArgumentException("Found multiple (" + matchCount + ") public classes implementing "
                    + "the HarpoonExtension interface in the file. The file must contain exactly ONE extension class.");
        }

        String qualifiedName = (packageName == null || packageName.isBlank())
                ? className
                : packageName + "." + className;

        Path tempDir = Files.createTempDirectory("harpoon-extension-");
        Path sourceRoot = tempDir.resolve("src");
        Path outDir = tempDir.resolve("out");
        try {
            Path packageDir = (packageName == null || packageName.isBlank())
                    ? sourceRoot
                    : sourceRoot.resolve(packageName.replace('.', '/'));
            Files.createDirectories(packageDir);
            Files.createDirectories(outDir);
            Path sourceCopy = packageDir.resolve(className + ".java");
            Files.writeString(sourceCopy, source, StandardCharsets.UTF_8);

            DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
            try (StandardJavaFileManager fileManager =
                    compiler.getStandardFileManager(diagnostics, Locale.getDefault(), StandardCharsets.UTF_8)) {
                fileManager.setLocation(StandardLocation.CLASS_OUTPUT, List.of(outDir.toFile()));
                fileManager.setLocation(StandardLocation.CLASS_PATH, currentClasspath());

                Iterable<? extends JavaFileObject> units =
                        fileManager.getJavaFileObjectsFromPaths(List.of(sourceCopy));
                StringWriter extra = new StringWriter();
                JavaCompiler.CompilationTask task =
                        compiler.getTask(extra, fileManager, diagnostics, null, null, units);
                boolean ok = task.call();
                if (!ok) {
                    StringBuilder msg = new StringBuilder("Extension failed to compile:\n");
                    for (Diagnostic<? extends JavaFileObject> d : diagnostics.getDiagnostics()) {
                        msg.append(d).append('\n');
                    }
                    if (!extra.toString().isBlank()) {
                        msg.append(extra);
                    }
                    throw new IllegalArgumentException(msg.toString());
                }
            }

            Map<String, byte[]> compiledClasses = readCompiledClasses(outDir);
            ClassLoader loader = new InMemoryClassLoader(ScriptCompiler.class.getClassLoader(), compiledClasses);
            Class<?> loadedClass;
            try {
                loadedClass = Class.forName(qualifiedName, true, loader);
            } catch (ClassNotFoundException e) {
                throw new IllegalArgumentException("Failed to load the compiled class (" + qualifiedName + ").", e);
            } catch (LinkageError e) {
                // Mostly a static initialiser that threw: an Error would pass every caller's catch (Exception).
                Throwable cause = e.getCause() == null ? e : e.getCause();
                throw new IllegalArgumentException("Failed to initialise the extension class (" + qualifiedName
                        + "): " + cause, e);
            }
            Object instance;
            try {
                instance = loadedClass.getDeclaredConstructor().newInstance();
            } catch (ReflectiveOperationException e) {
                throw new IllegalArgumentException("Failed to instantiate the extension class (" + qualifiedName
                        + ") — it must have a no-arg constructor.", e);
            }
            if (!(instance instanceof HarpoonExtension) && !(instance instanceof HarpoonExtensionV2)) {
                throw new IllegalArgumentException("Class " + qualifiedName + " does not implement the "
                        + "HarpoonExtension (or HarpoonExtensionV2) interface.");
            }
            return instance;
        } finally {
            // Tüm .class baytları (iç/anonim sınıflar dahil) InMemoryClassLoader belleğine alındığı için
            // geçici klasör hem başarılı hem başarısız derlemede hemen silinir; disk sızıntısı oluşmaz.
            deleteRecursively(tempDir);
        }
    }

    private static Map<String, byte[]> readCompiledClasses(Path outDir) throws IOException {
        Map<String, byte[]> classes = new HashMap<>();
        try (var stream = Files.walk(outDir)) {
            for (Path p : (Iterable<Path>) stream::iterator) {
                if (Files.isRegularFile(p) && p.getFileName().toString().endsWith(".class")) {
                    String rel = outDir.relativize(p).toString().replace(File.separatorChar, '/');
                    String binaryName = rel.substring(0, rel.length() - ".class".length()).replace('/', '.');
                    classes.put(binaryName, Files.readAllBytes(p));
                }
            }
        }
        return classes;
    }

    private static final class InMemoryClassLoader extends ClassLoader {
        private final Map<String, byte[]> classes;

        InMemoryClassLoader(ClassLoader parent, Map<String, byte[]> classes) {
            super(parent);
            this.classes = Map.copyOf(classes);
        }

        @Override
        protected Class<?> findClass(String name) throws ClassNotFoundException {
            byte[] bytes = classes.get(name);
            if (bytes == null) {
                throw new ClassNotFoundException(name);
            }
            return defineClass(name, bytes, 0, bytes.length);
        }
    }

    /** Derleyicinin kullanıcı kodundaki "implements HarpoonExtension" ifadesini (ve varsa başka
     *  harpoon/bağımlılık sınıflarını) çözebilmesi için çalışan JVM'in kendi classpath'ini derleme
     *  classpath'i olarak verir. */
    private static List<File> currentClasspath() {
        List<File> files = new ArrayList<>();
        String cp = System.getProperty("java.class.path", "");
        for (String entry : cp.split(File.pathSeparator)) {
            if (!entry.isBlank()) {
                files.add(new File(entry));
            }
        }
        try {
            File self = new File(HarpoonExtension.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            if (!files.contains(self)) {
                files.add(self); // ekstra güvence; normalde java.class.path zaten yeterli olmalı
            }
        } catch (Exception ignored) {
            // java.class.path yeterli olmalı, bu yalnızca ekstra bir güvence katmanıydı
        }
        return files;
    }

    private static void deleteRecursively(Path root) {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (var stream = Files.walk(root)) {
            stream.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                    // en-iyi-çaba temizlik; kalırsa işletim sistemi geçici klasörü zamanla temizler
                }
            });
        } catch (IOException ignored) {
            // en-iyi-çaba temizlik
        }
    }

    /**
     * Yeni başlayanlar için örnek bir .java şablonu döner: HarpoonExtension'ı implemente eden,
     * onRequest'te isteğe basit bir header ekleyen, yorum satırlarıyla açıklanmış bir örnek sınıf.
     * "Eklentiler" sekmesindeki "Şablon oluştur" butonu bunu bir dosyaya yazar.
     */
    public static String templateSource() {
        return """
                import com.harpoon.core.HarpoonExtension;

                import java.nio.charset.StandardCharsets;

                /**
                 * Example Harpoon extension.
                 *
                 * IMPORTANT: This code runs without a sandbox; it has ALL of the JVM privileges that
                 * the application (i.e. YOU) has (file system, network, running commands, ...). Only
                 * compile and load code you wrote yourself or fully trust.
                 *
                 * You can edit this file and load it at runtime by compiling it with "Load (select
                 * .java file)" in the "Extensions" tab.
                 */
                public class ExampleExtension implements HarpoonExtension {

                    @Override
                    public byte[] onRequest(byte[] requestWire) {
                        // Example: add a simple header to every request passing through the proxy.
                        // "wire" is raw HTTP bytes (header lines + blank line + body); converting to
                        // text with ISO-8859-1 and back does not corrupt binary content.
                        String text = new String(requestWire, StandardCharsets.ISO_8859_1);
                        int firstLineEnd = text.indexOf("\\r\\n");
                        if (firstLineEnd < 0) {
                            return requestWire; // unexpected format; pass through untouched
                        }
                        String withHeader = text.substring(0, firstLineEnd + 2)
                                + "X-Harpoon-Extension: ExampleExtension\\r\\n"
                                + text.substring(firstLineEnd + 2);
                        return withHeader.getBytes(StandardCharsets.ISO_8859_1);
                    }

                    @Override
                    public byte[] onResponse(byte[] responseWire) {
                        // Default: leave the response untouched. Write a similar transform here if you want.
                        return responseWire;
                    }

                    @Override
                    public byte[] onWebSocketFrame(long connectionId, String direction, String opcode, byte[] payload) {
                        // Called for TEXT/BINARY WebSocket data frames after Rewrite Rules.
                        // Return payload unchanged unless this extension needs to transform it.
                        return payload;
                    }

                    @Override
                    public String name() {
                        return "Example Extension";
                    }
                }
                """;
    }

    /**
     * API v2 örneği: bağlamı (akış bilgisi, günlük, ayarlar) kullanan ve bir yetenek (bulgu ekleme) isteyen,
     * {@link HarpoonExtensionV2}'yi implemente eden şablon. Yetenek, kullanıcı Extensions sekmesinde onaylayana
     * kadar reddedilir.
     */
    public static String templateSourceV2() {
        return """
                import com.harpoon.core.ExtensionContext;
                import com.harpoon.core.HarpoonExtensionV2;
                import com.harpoon.core.Severity;

                import java.nio.charset.StandardCharsets;
                import java.util.Set;

                /**
                 * Harpoon extension, API v2. Hooks run on extension worker threads with a 250 ms deadline;
                 * a late, failing or null-returning hook leaves the traffic unchanged.
                 * WARNING: no sandbox, this code has all of the application's privileges.
                 */
                public class ExampleExtensionV2 implements HarpoonExtensionV2 {

                    @Override
                    public Set<ExtensionContext.Capability> requestedCapabilities() {
                        // Denied until you approve it in the Extensions tab.
                        return Set.of(ExtensionContext.Capability.ADD_ISSUE);
                    }

                    @Override
                    public void init(ExtensionContext ctx) {
                        ctx.log().info("loaded; seen so far: " + ctx.settings().get("seen"));
                    }

                    @Override
                    public byte[] onResponse(byte[] responseWire, ExtensionContext ctx) {
                        String text = new String(responseWire, StandardCharsets.ISO_8859_1);
                        if (text.contains("X-Debug-Token:") && ctx.isApproved(ExtensionContext.Capability.ADD_ISSUE)) {
                            ctx.issues().add(Severity.LOW, "Debug token header",
                                    "Response of " + ctx.flow().host() + ctx.flow().path() + " exposes X-Debug-Token.");
                        }
                        return responseWire; // unchanged
                    }

                    @Override
                    public String name() {
                        return "Example Extension V2";
                    }
                }
                """;
    }
}
