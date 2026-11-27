package com.harpoon.core.check;

/**
 * A {@code .hcheck.json} file could not be loaded. The message names the file, the JSON path of the problem and a
 * reason, so the user can fix it without guessing — "login.hcheck.json: active.match.status: expected a number, got a
 * string".
 */
public final class CheckValidationException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final String file;
    private final String path;
    private final String reason;

    public CheckValidationException(String file, String path, String reason) {
        super((file == null || file.isBlank() ? "" : file + ": ") + (path == null || path.isBlank() ? "" : path + ": ")
                + reason);
        this.file = file == null ? "" : file;
        this.path = path == null ? "" : path;
        this.reason = reason == null ? "" : reason;
    }

    public String file() {
        return file;
    }

    public String path() {
        return path;
    }

    public String reason() {
        return reason;
    }
}
