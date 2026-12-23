package com.harpoon.core;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Properties;

/** A project-local, serializable definition of an Fuzzer attack. */
public final class FuzzerAttackDefinition {

    public static final String ATTACKS_DIRECTORY = "attacks";
    public static final String FILE_SUFFIX = ".attack";
    /** Legacy format: request bytes in the request charset (lossy for unencodable characters). */
    private static final String FORMAT_V1 = "harpoon-fuzzer-attack-v1";
    /** Current format: request text stored as UTF-8 (lossless); the charset is kept only for sending. */
    private static final String FORMAT = "harpoon-fuzzer-attack-v2";

    /** The payload editor's source mode and its raw UI settings. */
    public record PayloadSource(String mode, String listText, String from, String to, String step,
                                String filePath) {
        public PayloadSource {
            mode = value(mode);
            listText = value(listText);
            from = value(from);
            to = value(to);
            step = value(step);
            filePath = value(filePath);
        }

        private static String value(String s) {
            return s == null ? "" : s;
        }
    }

    private final String requestText;
    private final String charsetName;
    private final String host;
    private final int port;
    private final boolean tls;
    private final AttackType attackType;
    private final List<PayloadSource> payloadSources;
    private final List<PayloadTransform> processingRules;
    private final int concurrency;
    private final boolean applySessionRules;
    private final String grepRegex;
    private final String grepMode;
    /** Boru hattı anahtarları (Rewrite Rules, eklentiler); eski dosyalarda yoksa {@code false}. */
    private boolean applyRewrite;
    private boolean applyExtensions;

    public FuzzerAttackDefinition(byte[] requestBytes, Charset charset, String host, int port, boolean tls,
                                    AttackType attackType, List<PayloadSource> payloadSources,
                                    List<PayloadTransform> processingRules, int concurrency,
                                    boolean applySessionRules, String grepRegex, String grepMode) {
        this(requestBytes == null ? "" : new String(requestBytes,
                charset == null ? StandardCharsets.UTF_8 : charset), charset, host, port, tls, attackType,
                payloadSources, processingRules, concurrency, applySessionRules, grepRegex, grepMode);
    }

    /** Lossless variant: the request text is kept exactly, whatever the charset can encode. */
    public FuzzerAttackDefinition(String requestText, Charset charset, String host, int port, boolean tls,
                                    AttackType attackType, List<PayloadSource> payloadSources,
                                    List<PayloadTransform> processingRules, int concurrency,
                                    boolean applySessionRules, String grepRegex, String grepMode) {
        this.requestText = requestText == null ? "" : requestText;
        this.charsetName = (charset == null ? StandardCharsets.UTF_8 : charset).name();
        this.host = host == null ? "" : host;
        this.port = port;
        this.tls = tls;
        this.attackType = attackType == null ? AttackType.SINGLE : attackType;
        this.payloadSources = List.copyOf(payloadSources == null ? List.of() : payloadSources);
        this.processingRules = List.copyOf(processingRules == null ? List.of() : processingRules);
        this.concurrency = concurrency;
        this.applySessionRules = applySessionRules;
        this.grepRegex = grepRegex == null ? "" : grepRegex;
        this.grepMode = grepMode == null ? "Match" : grepMode;
    }

    /** Aynı tanım, verilen boru hattı anahtarlarıyla (kopya döner; bu nesne değişmez). */
    public FuzzerAttackDefinition withPipeline(boolean rewrite, boolean extensions) {
        FuzzerAttackDefinition copy = new FuzzerAttackDefinition(requestText, Charset.forName(charsetName), host, port,
                tls, attackType, payloadSources, processingRules, concurrency, applySessionRules, grepRegex, grepMode);
        copy.applyRewrite = rewrite;
        copy.applyExtensions = extensions;
        return copy;
    }

    public boolean applyRewrite() {
        return applyRewrite;
    }

    public boolean applyExtensions() {
        return applyExtensions;
    }

    /** The request encoded in {@link #charset()}; characters it cannot encode become '?'. */
    public byte[] requestBytes() {
        return requestText.getBytes(charset());
    }

    public Charset charset() {
        return Charset.forName(charsetName);
    }

    public String requestText() {
        return requestText;
    }

    public String host() {
        return host;
    }

    public int port() {
        return port;
    }

    public boolean tls() {
        return tls;
    }

    public AttackType attackType() {
        return attackType;
    }

    public List<PayloadSource> payloadSources() {
        return payloadSources;
    }

    public List<PayloadTransform> processingRules() {
        return processingRules;
    }

    public int concurrency() {
        return concurrency;
    }

    public boolean applySessionRules() {
        return applySessionRules;
    }

    public String grepRegex() {
        return grepRegex;
    }

    public String grepMode() {
        return grepMode;
    }

    /** Writes a small line-based file; values are base64 encoded so request text and rules are lossless. */
    public void save(Path file) throws IOException {
        if (file == null) {
            throw new IllegalArgumentException("Attack file is required");
        }
        Path parent = file.toAbsolutePath().normalize().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Properties p = new Properties();
        p.setProperty("format", FORMAT);
        p.setProperty("request.utf8.base64", encode(requestText));
        p.setProperty("request.charset", charsetName);
        p.setProperty("host", encode(host));
        p.setProperty("port", Integer.toString(port));
        p.setProperty("tls", Boolean.toString(tls));
        p.setProperty("attackType", attackType.name());
        p.setProperty("concurrency", Integer.toString(concurrency));
        p.setProperty("applySessionRules", Boolean.toString(applySessionRules));
        p.setProperty("applyRewrite", Boolean.toString(applyRewrite));
        p.setProperty("applyExtensions", Boolean.toString(applyExtensions));
        p.setProperty("grepRegex", encode(grepRegex));
        p.setProperty("grepMode", encode(grepMode));
        p.setProperty("payload.count", Integer.toString(payloadSources.size()));
        for (int i = 0; i < payloadSources.size(); i++) {
            PayloadSource source = payloadSources.get(i);
            String prefix = "payload." + i + ".";
            p.setProperty(prefix + "mode", source.mode());
            p.setProperty(prefix + "list", encode(source.listText()));
            p.setProperty(prefix + "from", encode(source.from()));
            p.setProperty(prefix + "to", encode(source.to()));
            p.setProperty(prefix + "step", encode(source.step()));
            p.setProperty(prefix + "file", encode(source.filePath()));
        }
        p.setProperty("rules.count", Integer.toString(processingRules.size()));
        for (int i = 0; i < processingRules.size(); i++) {
            PayloadTransform rule = processingRules.get(i);
            String prefix = "rule." + i + ".";
            p.setProperty(prefix + "type", rule.type() == null ? "" : rule.type().name());
            p.setProperty(prefix + "param", encode(rule.param()));
        }
        StringBuilder text = new StringBuilder("# ").append(FORMAT).append('\n');
        p.stringPropertyNames().stream().sorted().forEach(key ->
                text.append(key).append('=').append(p.getProperty(key)).append('\n'));
        Path tmp = Files.createTempFile(parent == null ? file.toAbsolutePath().getParent() : parent,
                ".attack-", ".tmp");
        try {
            Files.writeString(tmp, text.toString(), StandardCharsets.US_ASCII);
            try {
                Files.move(tmp, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                        java.nio.file.StandardCopyOption.ATOMIC_MOVE);
            } catch (java.nio.file.AtomicMoveNotSupportedException e) {
                Files.move(tmp, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    public static FuzzerAttackDefinition load(Path file) throws IOException {
        Properties p = new Properties();
        try (var reader = Files.newBufferedReader(file, StandardCharsets.US_ASCII)) {
            p.load(reader);
        }
        String format = LegacyNames.attackFileFormat(p.getProperty("format"));
        boolean v2 = FORMAT.equals(format);
        if (!v2 && !FORMAT_V1.equals(format)) {
            throw new IOException("Unsupported Fuzzer attack file format");
        }
        Charset charset;
        try {
            charset = Charset.forName(p.getProperty("request.charset", StandardCharsets.UTF_8.name()));
        } catch (RuntimeException e) {
            throw new IOException("Invalid request charset", e);
        }
        String request;
        if (v2) {
            request = new String(decodeRequired(p, "request.utf8.base64"), StandardCharsets.UTF_8);
        } else {
            request = new String(decodeRequired(p, "request.base64"), charset);
        }
        AttackType type;
        try {
            type = AttackType.valueOf(LegacyNames.attackType(p.getProperty("attackType", AttackType.SINGLE.name())));
        } catch (RuntimeException e) {
            throw new IOException("Invalid attack type", e);
        }
        List<PayloadSource> sources = new ArrayList<>();
        int sourceCount = count(p, "payload.count");
        for (int i = 0; i < sourceCount; i++) {
            String prefix = "payload." + i + ".";
            sources.add(new PayloadSource(p.getProperty(prefix + "mode", "List"),
                    decode(p.getProperty(prefix + "list", "")),
                    decode(p.getProperty(prefix + "from", "")),
                    decode(p.getProperty(prefix + "to", "")),
                    decode(p.getProperty(prefix + "step", "")),
                    decode(p.getProperty(prefix + "file", ""))));
        }
        List<PayloadTransform> rules = new ArrayList<>();
        int ruleCount = count(p, "rules.count");
        for (int i = 0; i < ruleCount; i++) {
            String prefix = "rule." + i + ".";
            PayloadTransform.Type ruleType;
            try {
                ruleType = PayloadTransform.Type.valueOf(
                        LegacyNames.enumConstant(PayloadTransform.Type.class, p.getProperty(prefix + "type")));
            } catch (RuntimeException e) {
                throw new IOException("Invalid payload rule type", e);
            }
            rules.add(new PayloadTransform(ruleType, decode(p.getProperty(prefix + "param", ""))));
        }
        return new FuzzerAttackDefinition(request, charset, decode(p.getProperty("host", "")),
                integer(p, "port", 80), Boolean.parseBoolean(p.getProperty("tls", "false")), type,
                sources, rules, integer(p, "concurrency", 5),
                Boolean.parseBoolean(p.getProperty("applySessionRules", "false")),
                decode(p.getProperty("grepRegex", "")), decode(p.getProperty("grepMode", encode("Match"))))
                .withPipeline(Boolean.parseBoolean(p.getProperty("applyRewrite", "false")),
                        Boolean.parseBoolean(p.getProperty("applyExtensions", "false")));
    }

    public static Path attacksDirectory(Path projectDir) {
        return projectDir.resolve(ATTACKS_DIRECTORY);
    }

    public static Path pathForName(Path projectDir, String name) {
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("Attack name is required");
        }
        String trimmed = name.trim();
        if (trimmed.endsWith(FILE_SUFFIX)) {
            trimmed = trimmed.substring(0, trimmed.length() - FILE_SUFFIX.length());
        }
        if (trimmed.isBlank() || ".".equals(trimmed) || "..".equals(trimmed)
                || trimmed.contains("/") || trimmed.contains("\\") || trimmed.contains(":")) {
            throw new IllegalArgumentException("Attack name must be a single file name");
        }
        return attacksDirectory(projectDir).resolve(trimmed + FILE_SUFFIX);
    }

    public static List<String> savedNames(Path projectDir) throws IOException {
        Path dir = attacksDirectory(projectDir);
        if (!Files.isDirectory(dir)) {
            return List.of();
        }
        try (var paths = Files.list(dir)) {
            return paths.filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().endsWith(FILE_SUFFIX))
                    .map(p -> p.getFileName().toString()
                            .substring(0, p.getFileName().toString().length() - FILE_SUFFIX.length()))
                    .sorted(Comparator.comparing(s -> s.toLowerCase(Locale.ROOT)))
                    .toList();
        }
    }

    /** The exact saved name that equals {@code name} ignoring case (the file system may be case-insensitive). */
    public static java.util.Optional<String> existingName(Path projectDir, String name) throws IOException {
        if (name == null || name.isBlank()) {
            return java.util.Optional.empty();
        }
        String wanted = name.trim();
        if (wanted.endsWith(FILE_SUFFIX)) {
            wanted = wanted.substring(0, wanted.length() - FILE_SUFFIX.length());
        }
        for (String saved : savedNames(projectDir)) {
            if (saved.equalsIgnoreCase(wanted)) {
                return java.util.Optional.of(saved);
            }
        }
        return java.util.Optional.empty();
    }

    public static void delete(Path projectDir, String name) throws IOException {
        Files.deleteIfExists(pathForName(projectDir, name));
    }

    private static int count(Properties p, String key) throws IOException {
        return integer(p, key, 0, 100_000);
    }

    private static int integer(Properties p, String key, int fallback) throws IOException {
        return integer(p, key, fallback, Integer.MAX_VALUE);
    }

    private static int integer(Properties p, String key, int fallback, int max) throws IOException {
        try {
            int value = Integer.parseInt(p.getProperty(key, Integer.toString(fallback)));
            if (value < 0 || value > max) {
                throw new NumberFormatException("out of range");
            }
            return value;
        } catch (NumberFormatException e) {
            throw new IOException("Invalid integer for " + key, e);
        }
    }

    private static String encode(String value) {
        return encode((value == null ? "" : value).getBytes(StandardCharsets.UTF_8));
    }

    private static String encode(byte[] value) {
        return Base64.getEncoder().encodeToString(value);
    }

    private static byte[] decodeRequired(Properties p, String key) throws IOException {
        String value = p.getProperty(key);
        if (value == null) {
            throw new IOException("Missing " + key);
        }
        return decodeBytes(value);
    }

    private static String decode(String value) throws IOException {
        return new String(decodeBytes(value), StandardCharsets.UTF_8);
    }

    private static byte[] decodeBytes(String value) throws IOException {
        try {
            return Base64.getDecoder().decode(value);
        } catch (IllegalArgumentException e) {
            throw new IOException("Invalid base64 value", e);
        }
    }

    @Override
    public boolean equals(Object other) {
        if (!(other instanceof FuzzerAttackDefinition that)) {
            return false;
        }
        return requestText.equals(that.requestText)
                && charsetName.equals(that.charsetName) && host.equals(that.host) && port == that.port
                && tls == that.tls && attackType == that.attackType
                && payloadSources.equals(that.payloadSources)
                && rulesEqual(processingRules, that.processingRules)
                && concurrency == that.concurrency && applySessionRules == that.applySessionRules
                && applyRewrite == that.applyRewrite && applyExtensions == that.applyExtensions
                && grepRegex.equals(that.grepRegex) && grepMode.equals(that.grepMode);
    }

    @Override
    public int hashCode() {
        int result = requestText.hashCode();
        result = 31 * result + charsetName.hashCode();
        result = 31 * result + host.hashCode();
        result = 31 * result + port;
        result = 31 * result + Boolean.hashCode(tls);
        result = 31 * result + attackType.hashCode();
        result = 31 * result + payloadSources.hashCode();
        for (PayloadTransform rule : processingRules) {
            result = 31 * result + rule.type().hashCode();
            result = 31 * result + rule.param().hashCode();
        }
        result = 31 * result + concurrency;
        result = 31 * result + Boolean.hashCode(applySessionRules);
        result = 31 * result + Boolean.hashCode(applyRewrite);
        result = 31 * result + Boolean.hashCode(applyExtensions);
        result = 31 * result + grepRegex.hashCode();
        return 31 * result + grepMode.hashCode();
    }

    private static boolean rulesEqual(List<PayloadTransform> left, List<PayloadTransform> right) {
        if (left.size() != right.size()) {
            return false;
        }
        for (int i = 0; i < left.size(); i++) {
            if (left.get(i).type() != right.get(i).type()
                    || !left.get(i).param().equals(right.get(i).param())) {
                return false;
            }
        }
        return true;
    }
}
