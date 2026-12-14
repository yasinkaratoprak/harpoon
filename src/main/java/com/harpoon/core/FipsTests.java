package com.harpoon.core;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The FIPS 140-2 statistical tests for randomness (monobit, poker, runs and long run) run over token samples.
 *
 * <p>The tests need a stream of exactly {@value #BLOCK_BITS} bits. Tokens are turned into bits like this:
 * <ol>
 *   <li>Only character positions whose value changes across the samples are used; a constant prefix or
 *       separator carries no randomness and would only fail the monobit test.</li>
 *   <li>The token alphabet is recognised from the characters seen: decimal, hexadecimal (either case),
 *       alphanumeric or Base64/Base64url. Each character becomes its index in that alphabet.</li>
 *   <li>For an alphabet whose size is a power of two (hex, Base64) every character gives all its bits. For any
 *       other alphabet (decimal, alphanumeric) a character gives {@code floor(log2(size))} bits only when its
 *       index is below that power of two, and is skipped otherwise. This rejection keeps the bits unbiased when
 *       the characters are uniform; mapping every character would make the high bit mostly zero.</li>
 * </ol>
 * The first {@value #BLOCK_BITS} bits are tested. With fewer bits the tests are not run, and the report says how
 * many more samples are needed. As with the entropy figures, passing is evidence, not proof: a predictable
 * generator (a counter run through a hash, for instance) passes every one of these tests.
 */
public final class FipsTests {

    /** Bits in one FIPS 140-2 test block. */
    public static final int BLOCK_BITS = 20_000;

    /** Monobit: the number of ones must lie strictly between these bounds. */
    static final int MONOBIT_LOW = 9_725;
    static final int MONOBIT_HIGH = 10_275;
    /** Poker statistic bounds (exclusive). */
    static final double POKER_LOW = 2.16;
    static final double POKER_HIGH = 46.17;
    /** Runs: allowed range (inclusive) for runs of length 1, 2, 3, 4, 5 and 6+, for zeros and ones alike. */
    static final int[][] RUN_BOUNDS = {
            {2_315, 2_685}, {1_114, 1_386}, {527, 723}, {240, 384}, {103, 209}, {103, 209}};
    /** Long run: a run of this many equal bits or more fails. */
    static final int LONG_RUN = 26;

    /** One test's outcome; {@code detail} gives the statistic and the bounds it was held to. */
    public record TestResult(String name, boolean passed, String detail) {
    }

    /**
     * The whole report. {@code results} is empty when the tests could not run; {@code note} then says why.
     * {@code alphabet} names the recognised alphabet, or is {@code null} when none was recognised.
     */
    public record Report(String alphabet, int bitsAvailable, int samplesNeeded, List<TestResult> results, String note) {

        /** True when the tests ran on a full block. */
        public boolean ran() {
            return !results.isEmpty();
        }

        /** True when the tests ran and every one passed. */
        public boolean allPassed() {
            return ran() && results.stream().allMatch(TestResult::passed);
        }
    }

    private static final String DECIMAL = "0123456789";
    private static final String HEX = "0123456789abcdef";
    private static final String ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    private static final String BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    private static final String BASE64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    private FipsTests() {
    }

    /** Turns the samples into bits (see the class description) and runs the four tests on the first block. */
    public static Report run(List<String> tokens) {
        if (tokens == null || tokens.size() < 2) {
            return new Report(null, 0, 0, List.of(), "At least 2 samples are required.");
        }
        int length = tokens.stream().mapToInt(String::length).min().orElse(0);
        List<Integer> varying = varyingPositions(tokens, length);
        if (varying.isEmpty()) {
            return new Report(null, 0, 0, List.of(), "No character position changes across the samples.");
        }
        Alphabet alphabet = Alphabet.recognise(tokens, varying);
        if (alphabet == null) {
            return new Report(null, 0, 0, List.of(), "The token alphabet was not recognised "
                    + "(expected decimal, hex, alphanumeric or Base64), so the tokens cannot be turned into bits.");
        }
        BitStream bits = new BitStream();
        for (String t : tokens) {
            for (int pos : varying) {
                alphabet.append(t.charAt(pos), bits);
            }
        }
        int available = bits.size();
        if (available < BLOCK_BITS) {
            double perSample = (double) available / tokens.size();
            int needed = perSample <= 0 ? 0 : (int) Math.ceil(BLOCK_BITS / perSample);
            String more = needed > 0 ? " About " + needed + " samples of this kind are needed." : "";
            return new Report(alphabet.name, available, needed, List.of(), String.format(Locale.ROOT,
                    "The samples gave %,d bits; the FIPS tests need %,d.%s", available, BLOCK_BITS, more));
        }
        boolean[] block = bits.first(BLOCK_BITS);
        return new Report(alphabet.name, available, 0, test(block), null);
    }

    /** Runs the four tests on exactly {@value #BLOCK_BITS} bits. */
    public static List<TestResult> test(boolean[] block) {
        if (block == null || block.length != BLOCK_BITS) {
            throw new IllegalArgumentException("The FIPS tests need exactly " + BLOCK_BITS + " bits");
        }
        return List.of(monobit(block), poker(block), runs(block), longRun(block));
    }

    static TestResult monobit(boolean[] b) {
        int ones = 0;
        for (boolean bit : b) {
            if (bit) {
                ones++;
            }
        }
        boolean pass = ones > MONOBIT_LOW && ones < MONOBIT_HIGH;
        return new TestResult("Monobit", pass, String.format(Locale.ROOT,
                "%,d ones (pass: %,d < ones < %,d)", ones, MONOBIT_LOW, MONOBIT_HIGH));
    }

    static TestResult poker(boolean[] b) {
        int[] f = new int[16];
        for (int i = 0; i + 3 < b.length; i += 4) {     // whole 4-bit segments only
            int v = (b[i] ? 8 : 0) | (b[i + 1] ? 4 : 0) | (b[i + 2] ? 2 : 0) | (b[i + 3] ? 1 : 0);
            f[v]++;
        }
        double sum = 0;
        for (int c : f) {
            sum += (double) c * c;
        }
        int segments = b.length / 4;
        double x = (16.0 / segments) * sum - segments;
        boolean pass = x > POKER_LOW && x < POKER_HIGH;
        return new TestResult("Poker", pass, String.format(Locale.ROOT,
                "X = %.2f (pass: %.2f < X < %.2f)", x, POKER_LOW, POKER_HIGH));
    }

    static TestResult runs(boolean[] b) {
        int[][] counts = new int[2][6];      // [bit][run length 1..6+]
        forEachRun(b, (bit, len) -> counts[bit ? 1 : 0][Math.min(len, 6) - 1]++);
        List<String> failures = new ArrayList<>();
        for (int bit = 0; bit < 2; bit++) {
            for (int i = 0; i < 6; i++) {
                int n = counts[bit][i];
                if (n < RUN_BOUNDS[i][0] || n > RUN_BOUNDS[i][1]) {
                    failures.add(String.format(Locale.ROOT, "%d runs of %s of length %s (allowed %,d to %,d)",
                            n, bit == 1 ? "ones" : "zeros", i == 5 ? "6+" : Integer.toString(i + 1),
                            RUN_BOUNDS[i][0], RUN_BOUNDS[i][1]));
                }
            }
        }
        String detail = failures.isEmpty()
                ? String.format(Locale.ROOT, "runs of length 1 to 6+: zeros %s, ones %s",
                java.util.Arrays.toString(counts[0]), java.util.Arrays.toString(counts[1]))
                : String.join("; ", failures);
        return new TestResult("Runs", failures.isEmpty(), detail);
    }

    static TestResult longRun(boolean[] b) {
        int[] longest = {0};
        forEachRun(b, (bit, len) -> longest[0] = Math.max(longest[0], len));
        boolean pass = longest[0] < LONG_RUN;
        return new TestResult("Long run", pass, String.format(Locale.ROOT,
                "longest run %d bits (pass: shorter than %d)", longest[0], LONG_RUN));
    }

    private interface RunSink {
        void accept(boolean bit, int length);
    }

    private static void forEachRun(boolean[] b, RunSink sink) {
        int i = 0;
        while (i < b.length) {
            int j = i;
            while (j < b.length && b[j] == b[i]) {
                j++;
            }
            sink.accept(b[i], j - i);
            i = j;
        }
    }

    private static List<Integer> varyingPositions(List<String> tokens, int length) {
        List<Integer> out = new ArrayList<>();
        for (int pos = 0; pos < length; pos++) {
            char first = tokens.get(0).charAt(pos);
            for (String t : tokens) {
                if (t.charAt(pos) != first) {
                    out.add(pos);
                    break;
                }
            }
        }
        return out;
    }

    /** A recognised token alphabet and how one of its characters becomes bits. */
    private static final class Alphabet {
        final String name;
        final Map<Character, Integer> index = new HashMap<>();
        final int bitsPerChar;
        final int limit;          // indices at or above this are rejected

        private Alphabet(String name, String chars, boolean caseInsensitive) {
            this.name = name;
            for (int i = 0; i < chars.length(); i++) {
                index.put(chars.charAt(i), i);
                if (caseInsensitive) {
                    index.put(Character.toUpperCase(chars.charAt(i)), i);
                }
            }
            int size = chars.length();
            int bits = 31 - Integer.numberOfLeadingZeros(size);
            this.bitsPerChar = bits;
            this.limit = 1 << bits;
        }

        void append(char c, BitStream out) {
            Integer v = index.get(c);
            if (v == null || v >= limit) {
                return;
            }
            for (int k = bitsPerChar - 1; k >= 0; k--) {
                out.add(((v >> k) & 1) == 1);
            }
        }

        /** Picks the smallest known alphabet that holds every character at the varying positions. */
        static Alphabet recognise(List<String> tokens, List<Integer> varying) {
            boolean digit = false;
            boolean hexLetter = false;
            boolean otherLetter = false;
            boolean plusSlash = false;
            boolean dashUnderscore = false;
            for (String t : tokens) {
                for (int pos : varying) {
                    char c = t.charAt(pos);
                    if (c >= '0' && c <= '9') {
                        digit = true;
                    } else if ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
                        hexLetter = true;
                    } else if ((c >= 'g' && c <= 'z') || (c >= 'G' && c <= 'Z')) {
                        otherLetter = true;
                    } else if (c == '+' || c == '/') {
                        plusSlash = true;
                    } else if (c == '-' || c == '_') {
                        dashUnderscore = true;
                    } else {
                        return null;
                    }
                }
            }
            if (plusSlash && dashUnderscore) {
                return null;
            }
            if (plusSlash) {
                return new Alphabet("Base64", BASE64, false);
            }
            if (dashUnderscore) {
                return new Alphabet("Base64url", BASE64URL, false);
            }
            if (otherLetter) {
                return new Alphabet("alphanumeric", ALNUM, false);
            }
            if (hexLetter) {
                return new Alphabet("hexadecimal", HEX, true);
            }
            return digit ? new Alphabet("decimal", DECIMAL, false) : null;
        }
    }

    /** A growable bit buffer. */
    private static final class BitStream {
        private boolean[] bits = new boolean[1024];
        private int size;

        void add(boolean bit) {
            if (size == bits.length) {
                bits = java.util.Arrays.copyOf(bits, bits.length * 2);
            }
            bits[size++] = bit;
        }

        int size() {
            return size;
        }

        boolean[] first(int n) {
            return java.util.Arrays.copyOf(bits, n);
        }
    }
}
