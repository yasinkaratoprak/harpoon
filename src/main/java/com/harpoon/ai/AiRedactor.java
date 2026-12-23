package com.harpoon.ai;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/** Heuristic defence in depth. The user reviews every payload, including project regex matches. */
public final class AiRedactor {
    public record Result(String text, int count) { }
    /** Quoted text in which a backslash escapes the next character, and the same inside a JSON string (\"...\"), where escapes are doubled. */
    private static final String QUOTED = "\"[^\"\\\\\\r\\n]{0,4096}+(?:\\\\.[^\"\\\\\\r\\n]{0,4096}+){0,200}+\"|\\\\\"[^\"\\\\\\r\\n]{0,4096}+(?:\\\\\\\\(?:\\\\\\\\|\\\\\"|[^\"\\\\\\r\\n])[^\"\\\\\\r\\n]{0,4096}+){0,200}+\\\\\"";
    private static final String VALUE = "(?:" + QUOTED + "|'[^'\\r\\n]{0,4096}'|[^\\s&,;<>]{1,4096})";
    private static final List<Pattern> BUILTIN = List.of(
            Pattern.compile("(?im)(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key)\\s*:[^\\r\\n]*(?:\\r?\\n[ \\t]+[^\\r\\n]*)*"),
            Pattern.compile("(?i)(?:[\\\"']?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|token|password|passwd|secret|client[_-]?secret|session[_-]?id)\\\\?[\\\"']?\\s*[:=]\\s*)(?:" + QUOTED + "|\\\"[^\\\"\\\\]*\\\"|'[^']*'|[^\\s&,;<>]+)"),
            Pattern.compile("(?i)\\bBearer\\s+[^\\s\\\"'<>]+"),
            Pattern.compile("\\beyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\b"),
            Pattern.compile("\\b(?:sk-[A-Za-z0-9_-]{8,}|AKIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{16,})\\b"),
            // PEM private key blocks; body bounded, falls back to base64 body when the END line is missing.
            Pattern.compile("-----BEGIN (?:[A-Z0-9]+ ){0,4}PRIVATE KEY(?: BLOCK)?-----(?:[\\s\\S]{0,16384}?-----END (?:[A-Z0-9]+ ){0,4}PRIVATE KEY(?: BLOCK)?-----|[A-Za-z0-9+/=\\s]{0,16384})"),
            // Auth-ish header names (whole hyphen-separated segment): X-Auth, X-Auth-Token, Private-Token, X-Amz-Security-Token ...
            Pattern.compile("(?im)^[ \\t]*(?:[A-Za-z0-9_]{1,40}-){0,6}(?:auth|token|secret|key|apikey|session|csrf|xsrf|password)(?:-[A-Za-z0-9_]{1,40}){0,6}[ \\t]*:[^\\r\\n]*(?:\\r?\\n[ \\t]+[^\\r\\n]*)*"),
            // Hidden/other inputs with a secret-ish name: masks from <input up to the end of the value attribute, either order.
            Pattern.compile("(?i)<input\\b(?=[^>]{0,300}?\\bname\\s*=\\s*[\"']?[\\w.\\[\\]-]{0,40}?(?:csrf|xsrf|token|secret|passw|pwd|auth(?!or)|session|signature|nonce)[\\w.\\[\\]-]{0,40}+[\"'\\s>/])[^>]{0,500}?\\bvalue\\s*=\\s*(?:\"[^\"]{0,2000}\"|'[^']{0,2000}'|[^\\s>]{1,2000})"),
            // Secret-ish word anywhere in a key name (aws_secret_access_key, PHPSESSID, csrf_token ...); ':' '=' or %3A/%3D separator.
            Pattern.compile("(?i)(?<![A-Za-z0-9_.-])[\"']?[A-Za-z0-9_.-]{0,40}?(?:secret|passw|pwd|token|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|credential|session|sessid)[A-Za-z0-9_.-]{0,40}\\\\?[\"']?\\s{0,4}(?:[:=]|%3[AD])[ \\t]{0,4}" + VALUE),
            // Very generic names: only as whole key names.
            Pattern.compile("(?i)(?<![A-Za-z0-9_.-])[\"']?(?:pwd|pass|auth|credentials?|csrf|xsrf|signature|sig|otp|pin|sid|connect\\.sid|private_key)\\\\?[\"']?\\s{0,4}(?:[:=]|%3[AD])[ \\t]{0,4}" + VALUE),
            // 'code' is common (HTTP status): only long values such as OAuth codes.
            Pattern.compile("(?i)(?<![A-Za-z0-9_.-])[\"']?code[\"']?\\s{0,4}(?:[:=]|%3[AD])[ \\t]{0,4}[\"']?[^\\s&,;<>\"']{10,4096}"),
            // XML elements with a secret-ish name, such as SOAP's <wsse:Password>.
            Pattern.compile("(?i)<(?:[\\w.-]{1,40}:)?[\\w.-]{0,40}?(?:secret|passw|pwd|token|api[_-]?key|credential|sessid)[\\w.-]{0,40}(?:\\s[^<>]{0,300})?>"
                    + "\\s{0,20}(?:<!\\[CDATA\\[[\\s\\S]{0,4096}?\\]\\]>|[^<]{1,4096})(?=\\s{0,20}</)"),
            // URL userinfo: keep scheme and host.
            Pattern.compile("(?<=://)[^\\s/@:\"'<>]{1,200}:[^\\s/@\"'<>]{1,200}(?=@)"),
            // Well-known token shapes.
            Pattern.compile("\\b(?:AIza[0-9A-Za-z_-]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{20,}|[rs]k_(?:live|test)_[A-Za-z0-9]{10,}"
                    + "|github_pat_[A-Za-z0-9_]{22,}|npm_[A-Za-z0-9]{36}|ya29\\.[A-Za-z0-9_-]{20,}|SG\\.[A-Za-z0-9_-]{16,}\\.[A-Za-z0-9_-]{16,}|ASIA[A-Z0-9]{16})"));
    /** Every credential name above, up to the opening quote of its value. */
    private static final Pattern BEFORE_QUOTED = Pattern.compile("(?i)(?:(?:secret|passw|pwd|token|api[_-]?key|access[_-]?key|private[_-]?key"
            + "|auth[_-]?key|credential|session|sessid)[A-Za-z0-9_.-]{0,40}|(?<![A-Za-z0-9_.-])(?:pass|auth|csrf|xsrf|signature|sig|otp|pin|sid|connect\\.sid|code))"
            + "[\"']?\\s{0,20}[:=]\\s{0,20}\"");
    private final List<Pattern> patterns = new ArrayList<>(BUILTIN);
    public AiRedactor(List<String> regexes) { this(regexes, ""); }
    public AiRedactor(List<String> regexes, String credential) {
        if (regexes.size() > 32) throw new IllegalArgumentException("At most 32 project redaction expressions.");
        if (credential != null && !credential.isEmpty()) patterns.add(Pattern.compile(Pattern.quote(credential)));
        for (String regex : regexes) {
            if (regex.isBlank()) continue;
            if (regex.length() > 256) throw new IllegalArgumentException("Redaction expressions are limited to 256 characters.");
            try { patterns.add(Pattern.compile(regex)); }
            catch (RuntimeException e) { throw new IllegalArgumentException("Invalid project redaction expression."); }
        }
    }
    public Result redact(String input) {
        String text = input;
        int count = 0;
        long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(2);
        text = com.harpoon.core.LongQuotedValues.mask(new BoundedSequence(text, deadline), BEFORE_QUOTED, "[REDACTED]");
        for (Pattern pattern : patterns) {
            var matcher = pattern.matcher(new BoundedSequence(text, deadline));
            var out = new StringBuilder();
            try {
                while (matcher.find()) { count++; matcher.appendReplacement(out, "[REDACTED]"); }
            } catch (StackOverflowError e) { throw new IllegalArgumentException("Redaction expression is too complex."); }
            matcher.appendTail(out);
            text = out.toString();
        }
        return new Result(text, count);
    }
    /** Java regexes otherwise ignore interruption, even on target-controlled pathological text. */
    private record BoundedSequence(String text, long deadline) implements CharSequence {
        public int length() { return text.length(); }
        public char charAt(int index) {
            if (Thread.currentThread().isInterrupted() || System.nanoTime() > deadline)
                throw new IllegalArgumentException("Redaction cancelled or expression time budget exceeded.");
            return text.charAt(index);
        }
        public CharSequence subSequence(int start, int end) { return new BoundedSequence(text.substring(start, end), deadline); }
        @Override public String toString() { return text; }
    }
}
