package com.harpoon.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;

/** Small helpers for the SQLite stores. */
public final class SqlConnections {
    private SqlConnections() {}

    /**
     * Closes a connection whose setup failed (for example a corrupt database file), keeping the original error.
     * Without this the file stays open, and on Windows an open file cannot be moved aside or deleted.
     */
    public static void closeAfterFailure(Connection db, Exception failure) {
        try {
            db.close();
        } catch (SQLException e) {
            failure.addSuppressed(e);
        }
    }

    /**
     * For a store that could not read its database. A file that is not a (sound) SQLite database is moved aside, so a
     * fresh one can be created and saving goes on. Any other failure (locked, I/O, a newer schema) leaves the file
     * alone; the caller must then not save, because its empty model would overwrite the stored data.
     *
     * @return whether the file was moved aside, so the store may save again
     */
    static boolean moveAsideIfCorrupt(Path file, Exception failure, org.slf4j.Logger log) {
        int code = failure instanceof SQLException s ? s.getErrorCode() & 0xff : 0;
        if (code != 11 /* SQLITE_CORRUPT */ && code != 26 /* SQLITE_NOTADB */) {
            return false;
        }
        Path aside = file.resolveSibling(file.getFileName() + ".corrupt-" + System.currentTimeMillis());
        try {
            Files.move(file, aside);
            for (String suffix : List.of("-wal", "-shm")) {
                Files.deleteIfExists(file.resolveSibling(file.getFileName() + suffix));
            }
        } catch (IOException moveFailed) {
            failure.addSuppressed(moveFailed);
            return false;
        }
        log.warn("{} is not a readable SQLite database ({}); it was moved to {} and a new one is started",
                file, failure.getMessage(), aside.getFileName());
        return true;
    }
}
