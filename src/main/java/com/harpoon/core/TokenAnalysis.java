package com.harpoon.core;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Token örneklerinin (session cookie, CSRF token vb.) rastgele mi yoksa tahmin edilebilir mi
 * olduğuna dair kaba bir gösterge üretir: pozisyon başına Shannon entropisi.
 * Burada yapılan kriptografik bir ispat DEĞİLDİR, yalnızca basit
 * bir istatistiksel ön izlenim sunar.
 */
public final class TokenAnalysis {

    /** Tek bir karakter pozisyonundaki dağılımın özeti. */
    public record PositionStat(int position, int distinctChars, double entropyBitsPerChar) {
    }

    /**
     * Analizin sonucu. {@code estimatedTotalBits}, pozisyonların birbirinden BAĞIMSIZ olduğu
     * varsayımıyla yapılan KABA bir toplam tahmindir; pozisyonlar arası gerçek bağımlılıkları
     * hesaba katmaz ve kriptografik bir kanıt değildir. {@code fips}, aynı örneklerin FIPS 140-2 istatistik
     * testleridir (bkz. {@link FipsTests}).
     */
    public record Result(int sampleCount, int tokenLength, List<PositionStat> perPosition,
                          double overallEntropyBitsPerChar, double estimatedTotalBits, Verdict verdict,
                          FipsTests.Report fips) {
    }

    /** Kaba rastgelelik göstergesi; kriptografik bir kanıt değildir, yalnızca bir işarettir. */
    public enum Verdict {
        LOW, MEDIUM, HIGH
    }

    private static final double LOW_THRESHOLD_BITS = 40.0;
    private static final double MEDIUM_THRESHOLD_BITS = 80.0;

    private TokenAnalysis() {
    }

    /**
     * Token örneklerini pozisyon bazında Shannon entropisiyle (log2 tabanlı, bit/karakter) analiz
     * eder. Tokenler farklı uzunlukta olabilir; en kısa token uzunluğuna göre kırpılır (en iyi
     * çaba, kullanıcıya eşit uzunluk zorunlu kılınmaz).
     *
     * <p>{@code verdict} ve {@code estimatedTotalBits} kriptografik bir ispat DEĞİLDİR; yalnızca
     * kaba bir gösterge sunar ve gerçek bir güvenlik değerlendirmesinin yerini tutmaz.
     *
     * @throws IllegalArgumentException {@code tokens} 2'den az örnek içeriyorsa
     */
    public static Result analyze(List<String> tokens) {
        if (tokens == null || tokens.size() < 2) {
            throw new IllegalArgumentException("At least 2 samples are required");
        }

        int tokenLength = tokens.stream().mapToInt(String::length).min().orElse(0);
        int alphabetSize = inferAlphabetSize(tokens, tokenLength);

        List<PositionStat> perPosition = new ArrayList<>();
        double entropySum = 0.0;
        for (int pos = 0; pos < tokenLength; pos++) {
            Map<Character, Integer> counts = new HashMap<>();
            for (String token : tokens) {
                counts.merge(token.charAt(pos), 1, Integer::sum);
            }
            double entropy = estimatePositionEntropyBits(counts.values(), tokens.size(), alphabetSize);
            perPosition.add(new PositionStat(pos, counts.size(), entropy));
            entropySum += entropy;
        }

        // Positions look independent even when the server only hands out a few tokens: repeats show how few.
        entropySum = Math.min(entropySum, collisionBits(tokens));
        double overall = tokenLength == 0 ? 0.0 : entropySum / tokenLength;
        double estimatedTotalBits = overall * tokenLength;
        Verdict verdict = estimatedTotalBits < LOW_THRESHOLD_BITS ? Verdict.LOW
                : estimatedTotalBits < MEDIUM_THRESHOLD_BITS ? Verdict.MEDIUM
                : Verdict.HIGH;

        return new Result(tokens.size(), tokenLength, perPosition, overall, estimatedTotalBits, verdict,
                FipsTests.run(tokens));
    }

    /**
     * The bits a token can have at most, judged by how often two samples are the same: {@code log2(pairs / equal
     * pairs)}, the estimate behind the birthday bound. Without a repeat the samples set no limit.
     */
    private static double collisionBits(List<String> tokens) {
        Map<String, Integer> seen = new HashMap<>();
        long equalPairs = 0;
        for (String token : tokens) {
            equalPairs += seen.merge(token, 1, Integer::sum) - 1;
        }
        long pairs = (long) tokens.size() * (tokens.size() - 1) / 2;
        return equalPairs == 0 ? Double.POSITIVE_INFINITY : Math.log((double) pairs / equalPairs) / Math.log(2);
    }

    /**
     * Küçük örneklem yanlılığını (plug-in Shannon entropisinin her zaman {@code log2(sampleCount)}
     * ile üstten sınırlanmasını) Good-Turing kapsama düzeltmesiyle giderir:
     * <ul>
     *   <li>Pozisyonda tek karakter varsa ({@code k <= 1}, sabit önek/sayaç basamağı) entropi 0'dır.</li>
     *   <li>Hiç tekil gözlem ({@code count == 1}) kalmadıysa ({@code f1 == 0}, ör. büyük örneklemde
     *       doymuş dağılım veya sıralı sayaç) düzeltme sıfırdır; doğrudan Shannon entropisi döner.</li>
     *   <li>Az örneklemde tekil gözlemler baskınsa ({@code f1 > 0} ve {@code alphabetSize > k}),
     *       gözlenmemiş alfabe sembollerine Good-Turing kütlesi dağıtılır.</li>
     * </ul>
     */
    private static double estimatePositionEntropyBits(Collection<Integer> counts, int total, int alphabetSize) {
        int k = counts.size();
        if (k <= 1) {
            return 0.0;
        }
        int singletons = 0;
        for (int c : counts) {
            if (c == 1) {
                singletons++;
            }
        }
        if (singletons == 0 || alphabetSize <= k) {
            return shannonEntropyBits(counts, total);
        }
        int unseen = alphabetSize - k;
        double uTotal = ((double) singletons / total) * ((double) unseen / alphabetSize);
        double scale = 1.0 - uTotal;
        double entropy = 0.0;
        for (int count : counts) {
            double p = ((double) count / total) * scale;
            if (p > 0.0) {
                entropy -= p * (Math.log(p) / Math.log(2));
            }
        }
        double pUnseen = uTotal / unseen;
        if (pUnseen > 0.0) {
            entropy -= unseen * (pUnseen * (Math.log(pUnseen) / Math.log(2)));
        }
        return entropy;
    }

    /** Token kümesinde gözlenen karakter sınıfından etkin alfabe büyüklüğünü tahmin eder. */
    private static int inferAlphabetSize(List<String> tokens, int tokenLength) {
        if (tokenLength <= 0) {
            return 0;
        }
        Set<Character> distinct = new HashSet<>();
        boolean digit = false;
        boolean hexLower = false;
        boolean hexUpper = false;
        boolean otherLower = false;
        boolean otherUpper = false;
        boolean other = false;
        for (String t : tokens) {
            for (int i = 0; i < t.length(); i++) {
                char c = t.charAt(i);
                distinct.add(c);
                if (c >= '0' && c <= '9') {
                    digit = true;
                } else if (c >= 'a' && c <= 'f') {
                    hexLower = true;
                } else if (c >= 'A' && c <= 'F') {
                    hexUpper = true;
                } else if (c >= 'g' && c <= 'z') {
                    otherLower = true;
                } else if (c >= 'G' && c <= 'Z') {
                    otherUpper = true;
                } else {
                    other = true;
                }
            }
        }
        if (distinct.size() <= 2) {
            return distinct.size();
        }
        boolean anyLower = hexLower || otherLower;
        boolean anyUpper = hexUpper || otherUpper;
        int classSize;
        if (!other && !otherLower && !otherUpper) {
            if (digit && !hexLower && !hexUpper) {
                classSize = 10;
            } else if (hexLower && hexUpper) {
                classSize = digit ? 22 : 12;
            } else {
                classSize = 16;
            }
        } else if (!other) {
            int alpha = (anyLower ? 26 : 0) + (anyUpper ? 26 : 0);
            classSize = alpha + (digit ? 10 : 0);
        } else {
            classSize = 64;
        }
        return Math.max(classSize, distinct.size());
    }

    /** -Σ p·log2(p) biçiminde Shannon entropisi (bit cinsinden). */
    private static double shannonEntropyBits(Collection<Integer> counts, int total) {
        double entropy = 0.0;
        for (int count : counts) {
            double p = (double) count / total;
            entropy -= p * (Math.log(p) / Math.log(2));
        }
        return entropy;
    }
}
