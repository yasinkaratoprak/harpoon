package com.harpoon.core;

import com.harpoon.core.classify.FindingClassification;

import java.util.List;

/** Pasif ya da aktif taramada bulunan tek bir güvenlik gözlemi. */
public record Issue(Severity severity, String title, String detail, String host, String path,
                    FindingClassification classification, List<Evidence> evidence) {

    /**
     * Aktif bir kontrolün kararını dayandırdığı tek bir istek/yanıt anlık görüntüsü (taban çizgisi,
     * mutasyon ya da kontrol). Baytlar kopyalanarak alınıp verilir, böylece kaydedilen kanıt sonradan
     * değişmez. {@code label} insana yönelik kısa bir etikettir ("baseline", "mutation", "control").
     * {@code oobEvents}, bu isteğin tetiklediği OOB etkileşimlerinin kısa özetidir (yoksa boş).
     * {@link FindingStore}, bu kanıtı etiketi ve OOB özetiyle {@link Finding.Evidence}'a çevirerek Issues
     * detayında gösterir.
     */
    public record Evidence(String label, byte[] request, byte[] response, long timingMillis, String oobEvents) {
        public Evidence {
            label = label == null ? "" : label;
            request = request == null ? new byte[0] : request.clone();
            response = response == null ? null : response.clone();
            oobEvents = oobEvents == null ? "" : oobEvents;
        }

        /** OOB olayı olmayan bir anlık görüntü. */
        public Evidence(String label, byte[] request, byte[] response, long timingMillis) {
            this(label, request, response, timingMillis, "");
        }

        @Override
        public byte[] request() {
            return request.clone();
        }

        @Override
        public byte[] response() {
            return response == null ? null : response.clone();
        }
    }

    public Issue(Severity severity, String title, String detail, String host, String path) {
        this(severity, title, detail, host, path, FindingClassification.EMPTY, List.of());
    }

    public Issue(Severity severity, String title, String detail, String host, String path,
                 FindingClassification classification) {
        this(severity, title, detail, host, path, classification, List.of());
    }

    public Issue {
        if (classification == null) classification = FindingClassification.EMPTY;
        evidence = evidence == null ? List.of() : List.copyOf(evidence);
    }

    public Issue withClassification(FindingClassification value) {
        return new Issue(severity, title, detail, host, path, value, evidence);
    }

    public Issue withoutClassification() {
        return withClassification(FindingClassification.EMPTY);
    }

    /** Taban çizgisi / mutasyon / kontrol alışverişlerini bu bulguya kanıt olarak iliştirir. */
    public Issue withEvidence(List<Evidence> value) {
        return new Issue(severity, title, detail, host, path, classification, value);
    }
}
