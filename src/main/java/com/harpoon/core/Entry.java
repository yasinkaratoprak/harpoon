package com.harpoon.core;

/** Geçmişteki tek bir istek/yanıt çifti. Mesajlar wire formatında saklanır. */
public record Entry(
        long id,
        long timeMillis,
        boolean tls,
        String host,
        int port,
        String method,
        String path,
        int status,
        byte[] request,
        byte[] response,
        long durationMillis,
        BodyStore.Ref requestBody, BodyStore.Ref responseBody, Full full) {

    /**
     * Sizes of the complete stored messages when this in-memory copy only holds their first bytes (the History
     * window keeps previews; the complete entry is read with {@code HistoryStore.getFull(id)}).
     */
    public record Full(long requestSize, long responseSize) {
    }

    public Entry(long id, long timeMillis, boolean tls, String host, int port, String method, String path, int status,
                 byte[] request, byte[] response, long durationMillis, BodyStore.Ref requestBody, BodyStore.Ref responseBody) {
        this(id, timeMillis, tls, host, port, method, path, status, request, response, durationMillis, requestBody,
                responseBody, null);
    }

    public Entry(long id, long timeMillis, boolean tls, String host, int port, String method, String path, int status,
                 byte[] request, byte[] response, long durationMillis) {
        this(id, timeMillis, tls, host, port, method, path, status, request, response, durationMillis, null, null);
    }
    public long responseSize() {
        if (responseBody != null) return responseBody.size();
        if (full != null) return full.responseSize();
        return response == null ? 0 : response.length;
    }

    /** Bytes of both messages as held in memory, without copying them. */
    long heldBytes() {
        return (request == null ? 0L : request.length) + (response == null ? 0L : response.length);
    }

    /** True when {@link #request()} / {@link #response()} hold only the first bytes of a message stored inline. */
    public boolean trimmed() { return full != null; }

    /** True when this copy is not the complete exchange (trimmed preview or spooled body): fetch it before sending/exporting. */
    public boolean partial() { return full != null || requestBody != null || responseBody != null; }

    /**
     * A copy that keeps at most {@code max} bytes of each message, remembering the real sizes. Entries that are not
     * stored (id 0) or already small enough are returned as they are, so nothing can be lost.
     */
    public Entry trimmedTo(int max) {
        int req = request == null ? 0 : request.length, res = response == null ? 0 : response.length;
        if (id <= 0 || full != null || (req <= max && res <= max)) {
            return this;
        }
        return new Entry(id, timeMillis, tls, host, port, method, path, status,
                req > max ? java.util.Arrays.copyOf(request, max) : request,
                res > max ? java.util.Arrays.copyOf(response, max) : response, durationMillis, requestBody, responseBody,
                new Full(req, res));
    }

    /**
     * {@code status} için özel sentinel: bu alışveriş Intercept'te kullanıcı tarafından düşürüldü
     * (istek hedefe hiç gitmedi, ya da yanıt tarayıcıya hiç ulaşmadı). Gerçek durum kodlarından
     * (>=100) ve ağ hatasını belirten 0'dan ayırt edilebilsin diye negatif bir değer seçildi; SQLite
     * tarafında şema değişikliği gerektirmez, mevcut {@code status} sütunu herhangi bir INTEGER'ı kabul eder.
     */
    public static final int STATUS_DROPPED = -1;
    /** Synthetic request from an explicit document import, never observed traffic. */
    public static final int STATUS_IMPORTED = -2;
    public boolean imported() { return status == STATUS_IMPORTED; }

    public Entry {
        request = request == null ? null : request.clone();
        response = response == null ? null : response.clone();
    }

    @Override
    public byte[] request() {
        return request == null ? null : request.clone();
    }

    @Override
    public byte[] response() {
        return response == null ? null : response.clone();
    }

    public String url() {
        boolean defaultPort = port == (tls ? 443 : 80);
        return (tls ? "https://" : "http://")
                + (host != null && host.contains(":") && !host.startsWith("[") ? "[" + host + "]" : host) + (defaultPort ? "" : ":" + port) + path;
    }

    /** Bu kayıt Intercept tarafından düşürülmüş mü (istek hedefe gitmeden ya da yanıt tarayıcıya ulaşmadan). */
    public boolean dropped() {
        return status == STATUS_DROPPED;
    }

    public Entry withId(long newId) {
        return new Entry(newId, timeMillis, tls, host, port, method, path, status, request, response, durationMillis, requestBody, responseBody, full);
    }
}
