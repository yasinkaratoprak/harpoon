package com.harpoon.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** İki metni satır bazında karşılaştırır (ortak baş/son daraltmalı LCS + büyük girdilerde Patience çapa bölme). */
public final class TextDiff {

    public enum Kind { SAME, ADDED, REMOVED }

    /** Tek bir çıktı satırı: sol (a) ve/veya sağ (b) metinden gelir. */
    public record Line(Kind kind, String text) {
    }

    /** Tek bir alt aralıkta LCS tablosunun hücre sayısı (n×m) bu sınırı aşarsa önce benzersiz satır
     *  çapalarıyla (Patience Diff) alt aralıklara bölünür; çapa bulunamazsa ucuz {@link #emitFallback}
     *  kullanılır. */
    private static final long MAX_LCS_CELLS = 4_000_000L;

    private TextDiff() {
    }

    public static List<Line> diff(String a, String b) {
        String normA = a == null ? "" : a.replace("\r\n", "\n");
        String normB = b == null ? "" : b.replace("\r\n", "\n");
        String[] left = normA.split("\n", -1);
        String[] right = normB.split("\n", -1);
        List<Line> out = new ArrayList<>(Math.max(left.length, right.length));
        diffRange(left, 0, left.length, right, 0, right.length, out, 0);
        return out;
    }

    private static void diffRange(String[] left, int lStart, int lEnd,
                                  String[] right, int rStart, int rEnd,
                                  List<Line> out, int depth) {
        // 1. Ortak baş satırlarını daralt
        while (lStart < lEnd && rStart < rEnd && left[lStart].equals(right[rStart])) {
            out.add(new Line(Kind.SAME, left[lStart]));
            lStart++;
            rStart++;
        }
        // 2. Ortak son satırlarını daralt
        int suffixCount = 0;
        while (lEnd > lStart && rEnd > rStart && left[lEnd - 1].equals(right[rEnd - 1])) {
            lEnd--;
            rEnd--;
            suffixCount++;
        }

        int n = lEnd - lStart;
        int m = rEnd - rStart;
        if (n == 0) {
            for (int j = rStart; j < rEnd; j++) {
                out.add(new Line(Kind.ADDED, right[j]));
            }
        } else if (m == 0) {
            for (int i = lStart; i < lEnd; i++) {
                out.add(new Line(Kind.REMOVED, left[i]));
            }
        } else if ((long) n * m <= MAX_LCS_CELLS) {
            lcsDiff(left, lStart, lEnd, right, rStart, rEnd, out);
        } else if (depth < 16) {
            List<int[]> anchors = findUniqueAnchors(left, lStart, lEnd, right, rStart, rEnd);
            if (anchors.isEmpty()) {
                emitFallback(left, lStart, lEnd, right, rStart, rEnd, out);
            } else {
                int curL = lStart;
                int curR = rStart;
                for (int[] anchor : anchors) {
                    int aL = anchor[0];
                    int aR = anchor[1];
                    if (aL > curL || aR > curR) {
                        diffRange(left, curL, aL, right, curR, aR, out, depth + 1);
                    }
                    out.add(new Line(Kind.SAME, left[aL]));
                    curL = aL + 1;
                    curR = aR + 1;
                }
                if (curL < lEnd || curR < rEnd) {
                    diffRange(left, curL, lEnd, right, curR, rEnd, out, depth + 1);
                }
            }
        } else {
            emitFallback(left, lStart, lEnd, right, rStart, rEnd, out);
        }

        // 3. Ortak son satırlarını ekle
        for (int k = 0; k < suffixCount; k++) {
            out.add(new Line(Kind.SAME, left[lEnd + k]));
        }
    }

    private static void lcsDiff(String[] left, int lStart, int lEnd,
                                String[] right, int rStart, int rEnd,
                                List<Line> out) {
        int n = lEnd - lStart;
        int m = rEnd - rStart;
        int[][] lcs = new int[n + 1][m + 1];
        for (int i = n - 1; i >= 0; i--) {
            for (int j = m - 1; j >= 0; j--) {
                if (left[lStart + i].equals(right[rStart + j])) {
                    lcs[i][j] = lcs[i + 1][j + 1] + 1;
                } else {
                    lcs[i][j] = Math.max(lcs[i + 1][j], lcs[i][j + 1]);
                }
            }
        }
        int i = 0;
        int j = 0;
        while (i < n && j < m) {
            if (left[lStart + i].equals(right[rStart + j])) {
                out.add(new Line(Kind.SAME, left[lStart + i]));
                i++;
                j++;
            } else if (lcs[i + 1][j] >= lcs[i][j + 1]) {
                out.add(new Line(Kind.REMOVED, left[lStart + i]));
                i++;
            } else {
                out.add(new Line(Kind.ADDED, right[rStart + j]));
                j++;
            }
        }
        while (i < n) {
            out.add(new Line(Kind.REMOVED, left[lStart + i++]));
        }
        while (j < m) {
            out.add(new Line(Kind.ADDED, right[rStart + j++]));
        }
    }

    /** Her iki aralıkta da tam birer kez geçen satırların en uzun artan ortak dizisini (LIS) bulur. */
    private static List<int[]> findUniqueAnchors(String[] left, int lStart, int lEnd,
                                                 String[] right, int rStart, int rEnd) {
        Map<String, Integer> leftPos = new HashMap<>();
        for (int i = lStart; i < lEnd; i++) {
            String s = left[i];
            leftPos.put(s, leftPos.containsKey(s) ? -1 : i);
        }
        Map<String, Integer> rightPos = new HashMap<>();
        for (int j = rStart; j < rEnd; j++) {
            String s = right[j];
            if (leftPos.getOrDefault(s, -1) >= 0) {
                rightPos.put(s, rightPos.containsKey(s) ? -1 : j);
            }
        }
        List<int[]> pairs = new ArrayList<>();
        for (int i = lStart; i < lEnd; i++) {
            String s = left[i];
            if (leftPos.getOrDefault(s, -1) == i) {
                int rIdx = rightPos.getOrDefault(s, -1);
                if (rIdx >= 0) {
                    pairs.add(new int[]{i, rIdx});
                }
            }
        }
        if (pairs.isEmpty()) {
            return List.of();
        }
        // Sağ indeks üzerinde O(k log k) LIS
        int k = pairs.size();
        int[] tails = new int[k];
        int[] prev = new int[k];
        Arrays.fill(prev, -1);
        int len = 0;
        for (int idx = 0; idx < k; idx++) {
            int rVal = pairs.get(idx)[1];
            int lo = 0;
            int hi = len;
            while (lo < hi) {
                int mid = (lo + hi) >>> 1;
                if (pairs.get(tails[mid])[1] < rVal) {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            if (lo > 0) {
                prev[idx] = tails[lo - 1];
            }
            tails[lo] = idx;
            if (lo == len) {
                len++;
            }
        }
        int[][] lis = new int[len][];
        int cur = tails[len - 1];
        for (int pos = len - 1; pos >= 0; pos--) {
            lis[pos] = pairs.get(cur);
            cur = prev[cur];
        }
        return Arrays.asList(lis);
    }

    private static void emitFallback(String[] left, int lStart, int lEnd,
                                     String[] right, int rStart, int rEnd,
                                     List<Line> out) {
        for (int i = lStart; i < lEnd; i++) {
            out.add(new Line(Kind.REMOVED, left[i]));
        }
        for (int j = rStart; j < rEnd; j++) {
            out.add(new Line(Kind.ADDED, right[j]));
        }
    }
}
