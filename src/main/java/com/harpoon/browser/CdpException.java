package com.harpoon.browser;

/** Bir CDP komutu tarayıcıdan hata döndürdü ya da bağlantı kapandığı için tamamlanamadı. */
public final class CdpException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final int code;

    /** Tarayıcının döndürdüğü hata (code, message). */
    public CdpException(int code, String message) {
        super(message);
        this.code = code;
    }

    public CdpException(String message) {
        this(0, message);
    }

    public CdpException(String message, Throwable cause) {
        super(message, cause);
        this.code = 0;
    }

    /** Protokol hata kodu; protokol dışı hatalarda (kapanma vb.) 0. */
    public int code() {
        return code;
    }
}
