package com.harpoon.core;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Fuzzer'da bir payload'a, istek şablonuna yerleştirilmeden önce sırayla uygulanan
 * {@link PayloadTransform} listesi.
 * Thread-safe'tir; kurallar eklenme sırasıyla uygulanır.
 */
public final class PayloadTransforms {

    private final List<PayloadTransform> rules = new CopyOnWriteArrayList<>();

    public void add(PayloadTransform r) {
        if (r != null) {
            rules.add(r);
        }
    }

    public void clear() {
        rules.clear();
    }

    public void remove(PayloadTransform r) {
        rules.remove(r);
    }

    /** Verilen indeksteki kuralı bir sıra yukarı taşır. */
    public synchronized void moveUp(int index) {
        if (index > 0 && index < rules.size()) {
            PayloadTransform current = rules.get(index);
            rules.set(index, rules.get(index - 1));
            rules.set(index - 1, current);
        }
    }

    /** Verilen indeksteki kuralı bir sıra aşağı taşır. */
    public synchronized void moveDown(int index) {
        if (index >= 0 && index < rules.size() - 1) {
            PayloadTransform current = rules.get(index);
            rules.set(index, rules.get(index + 1));
            rules.set(index + 1, current);
        }
    }

    /** Kuralların anlık kopyası (eklenme sırasıyla). */
    public List<PayloadTransform> rules() {
        return List.copyOf(rules);
    }

    /** Tüm kuralları eklenme sırasıyla payload'a uygular ve sonucu döner. */
    public String applyAll(String payload) {
        String result = payload;
        for (PayloadTransform r : rules) {
            result = r.apply(result);
        }
        return result;
    }
}
