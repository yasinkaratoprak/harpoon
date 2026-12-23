package com.harpoon.core;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/**
 * Fuzzer'da bir payload'a, istek şablonuna yerleştirilmeden önce sırayla uygulanan
 * {@link PayloadTransform} listesi.
 * Thread-safe'tir; kurallar eklenme sırasıyla uygulanır.
 */
public final class PayloadTransforms {

    /** Replaced as a whole on every change, so that running attacks never see a half-finished move. */
    private volatile List<PayloadTransform> rules = List.of();

    private synchronized void change(Consumer<List<PayloadTransform>> edit) {
        List<PayloadTransform> copy = new ArrayList<>(rules);
        edit.accept(copy);
        rules = List.copyOf(copy);
    }

    public void add(PayloadTransform r) {
        if (r != null) {
            change(list -> list.add(r));
        }
    }

    public void clear() {
        change(List::clear);
    }

    public void remove(PayloadTransform r) {
        change(list -> list.remove(r));
    }

    /** Verilen indeksteki kuralı bir sıra yukarı taşır. */
    public void moveUp(int index) {
        change(list -> {
            if (index > 0 && index < list.size()) {
                list.add(index - 1, list.remove(index));
            }
        });
    }

    /** Verilen indeksteki kuralı bir sıra aşağı taşır. */
    public void moveDown(int index) {
        change(list -> {
            if (index >= 0 && index < list.size() - 1) {
                list.add(index + 1, list.remove(index));
            }
        });
    }

    /** Kuralların anlık kopyası (eklenme sırasıyla). */
    public List<PayloadTransform> rules() {
        return new ArrayList<>(rules);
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
