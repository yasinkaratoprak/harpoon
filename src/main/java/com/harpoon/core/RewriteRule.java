package com.harpoon.core;

import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Tek bir "Rewrite Rules" kuralı: hedef (istek/yanıt), Java regex'i ve değiştirme metni.
 *
 * <p>Regex ilk kullanımda derlenir ve önbelleğe alınır. Geçersiz regex sessizce yok sayılır:
 * {@link #pattern()} {@code null} döner ve {@link #apply(String)} girdiyi aynen geri verir.
 */
public final class RewriteRule {

    /** Kuralın uygulanacağı mesaj yönü. */
    public enum Target {
        REQUEST("Request"),
        RESPONSE("Response");

        private final String label;

        Target(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    private volatile boolean enabled;
    private final Target target;
    private final String matchRegex;
    private final String replacement;

    private volatile Pattern compiled;
    private volatile boolean compileFailed;

    public RewriteRule(boolean enabled, Target target, String matchRegex, String replacement) {
        this.enabled = enabled;
        this.target = target == null ? Target.REQUEST : target;
        this.matchRegex = matchRegex == null ? "" : matchRegex;
        this.replacement = replacement == null ? "" : replacement;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public Target target() {
        return target;
    }

    public String matchRegex() {
        return matchRegex;
    }

    public String replacement() {
        return replacement;
    }

    /** Derlenmiş regex; boş ya da geçersizse {@code null}. */
    public Pattern pattern() {
        Pattern p = compiled;
        if (p != null) {
            return p;
        }
        if (compileFailed || matchRegex.isEmpty()) {
            return null;
        }
        try {
            p = Pattern.compile(matchRegex);
            compiled = p;
            return p;
        } catch (PatternSyntaxException e) {
            compileFailed = true;
            return null;
        }
    }

    /**
     * Kuralı metne uygular. Regex geçersiz/boşsa, replacement'taki grup başvurusu hatalıysa, ya da
     * eşleştirme bu metinde Java'nın backtracking motorunu güvenli yığın derinliğinin ötesine
     * taşırsa (ör. alternasyon içeren quantifier'lı — {@code (a|aa)+$} gibi — bir desenin, nokta
     * içermeyen uzun bir girdide ReDoS'a yol açması) girdi değişmeden döner.
     */
    public String apply(String text) {
        Pattern p = pattern();
        if (p == null) {
            return text;
        }
        try {
            return p.matcher(new Budgeted(text)).replaceAll(replacement);
        } catch (BudgetExceeded e) {
            // Yığını taşırmayan üstel backtracking: bütçe dolunca bırak, mesaj değişmeden geçsin. Proxy trafiğinde bu
            // kod bir Netty olay döngüsünde koşar; bütçesiz bir desen o döngüdeki her bağlantıyı dondururdu.
            return text;
        } catch (IllegalArgumentException | IndexOutOfBoundsException e) {
            return text; // geçersiz replacement (ör. "$9" olmayan grup)
        } catch (StackOverflowError e) {
            // Tehlikeli bir regex şekli + düşman bir girdi: catastrophic backtracking Java'nın
            // regex motorunu yığın taşmasına kadar sürükleyebilir. Derleme zamanında yakalanmayan
            // (PatternSyntaxException değil) ama çalışma zamanında bu metne karşı güvenli olmayan
            // bu kuralı, sınıfın "geçersiz/tehlikeli regex sessizce atlanır" sözleşmesiyle tutarlı
            // şekilde, bu çağrı için atla — uygulamayı/bağlantıyı çökertme.
            return text;
        }
    }

    /** Regex motorunun bu metin üzerinde atabileceği adım (charAt) sayısı: sabit pay + uzunlukla doğrusal pay. */
    static long stepBudget(int length) {
        return 20_000_000L + 400L * length;
    }

    private static final class BudgetExceeded extends RuntimeException {
        private static final long serialVersionUID = 1L;

        BudgetExceeded() {
            super(null, null, false, false);
        }
    }

    /**
     * Metni saran, okunan her karakteri sayan görünüm. Normal bir desen metni birkaç kez dolaşır; felaket
     * backtracking aynı karakterleri milyarlarca kez okur ve bütçeye takılır.
     */
    private static final class Budgeted implements CharSequence {
        private final String base;
        private long left;

        Budgeted(String base) {
            this.base = base;
            this.left = stepBudget(base.length());
        }

        @Override
        public char charAt(int index) {
            if (--left < 0) {
                throw new BudgetExceeded();
            }
            return base.charAt(index);
        }

        @Override
        public int length() {
            return base.length();
        }

        @Override
        public CharSequence subSequence(int start, int end) {
            return base.subSequence(start, end);
        }

        @Override
        public String toString() {
            return base;
        }
    }
}
