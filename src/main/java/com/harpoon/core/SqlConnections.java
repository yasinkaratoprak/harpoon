package com.harpoon.core;

import java.sql.Connection;
import java.sql.SQLException;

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
}
