package com.harpoon.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Fuzzer saldırı türleri: payload'ların pozisyonlara nasıl dağıtılacağını belirler. */
public enum AttackType {
    SINGLE("Single"),
    UNIFORM("Uniform"),
    PARALLEL("Parallel"),
    CARTESIAN("Cartesian");

    /** Üretilecek toplam satır sayısının üst sınırı (özellikle Cartesian'un çarpımsal patlamasına
     *  karşı OOM/donmayı önlemek için) — liste TAMAMEN üretilmeden, üretim sırasında erken kesilir. */
    private static final int MAX_COMBINATIONS = 60_000;

    private final String label;

    AttackType(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }

    /**
     * Her biri bir isteğe karşılık gelen, pozisyon sayısı kadar değer içeren satırlar üretir.
     * Single/Uniform tek bir ortak payload listesi (payloadSets.get(0)) kullanır;
     * Parallel/Cartesian her pozisyon için ayrı bir liste bekler (eksik pozisyon taban değerini kullanır).
     *
     * <p>Çıktı, girdi boyutundan bağımsız olarak {@link #MAX_COMBINATIONS} satırda kesilir — özellikle
     * Cartesian'un çarpımsal patlaması (ör. 4 pozisyon × 100.000 payload) tam olarak üretilmeden
     * erken durdurulur, böylece OOM/donma riski taşımaz.
     */
    public List<List<String>> combinations(int positionCount, List<List<String>> payloadSets, List<String> baseValues) {
        if (positionCount <= 0) {
            return List.of();
        }
        List<List<String>> out = new ArrayList<>();
        switch (this) {
            case SINGLE -> {
                if (payloadSets.isEmpty()) {
                    return out;
                }
                List<String> payloads = payloadSets.get(0);
                outer:
                for (int pos = 0; pos < positionCount; pos++) {
                    for (String payload : payloads) {
                        if (out.size() >= MAX_COMBINATIONS) {
                            break outer;
                        }
                        List<String> row = new ArrayList<>(baseValues);
                        row.set(pos, payload);
                        out.add(row);
                    }
                }
            }
            case UNIFORM -> {
                if (payloadSets.isEmpty()) {
                    return out;
                }
                List<String> payloads = payloadSets.get(0);
                for (String payload : payloads) {
                    if (out.size() >= MAX_COMBINATIONS) {
                        break;
                    }
                    out.add(Collections.nCopies(positionCount, payload));
                }
            }
            case PARALLEL -> {
                int usedSets = Math.min(positionCount, payloadSets.size());
                if (usedSets == 0) {
                    return out;
                }
                int n = Integer.MAX_VALUE;
                for (int pos = 0; pos < usedSets; pos++) {
                    n = Math.min(n, payloadSets.get(pos).size());
                }
                for (int i = 0; i < n; i++) {
                    if (out.size() >= MAX_COMBINATIONS) {
                        break;
                    }
                    List<String> row = new ArrayList<>();
                    for (int pos = 0; pos < positionCount; pos++) {
                        row.add(pos < payloadSets.size() ? payloadSets.get(pos).get(i) : baseValues.get(pos));
                    }
                    out.add(row);
                }
            }
            case CARTESIAN -> {
                // One empty set means no combination at all; the limit below would never be reached to say so.
                if (payloadSets.stream().limit(positionCount).noneMatch(List::isEmpty)) {
                    cartesian(positionCount, payloadSets, baseValues, 0, new ArrayList<>(), out);
                }
            }
        }
        return out;
    }

    private static void cartesian(int positionCount, List<List<String>> payloadSets, List<String> baseValues,
                                   int pos, List<String> current, List<List<String>> out) {
        if (out.size() >= MAX_COMBINATIONS) {
            return; // üst sınıra ulaşıldı: çarpımsal üretimi hemen durdur (kalanını hiç gezme)
        }
        if (pos == positionCount) {
            out.add(new ArrayList<>(current));
            return;
        }
        List<String> set = pos < payloadSets.size() ? payloadSets.get(pos) : List.of(baseValues.get(pos));
        for (String v : set) {
            if (out.size() >= MAX_COMBINATIONS) {
                return;
            }
            current.add(v);
            cartesian(positionCount, payloadSets, baseValues, pos + 1, current, out);
            current.remove(current.size() - 1);
        }
    }
}
