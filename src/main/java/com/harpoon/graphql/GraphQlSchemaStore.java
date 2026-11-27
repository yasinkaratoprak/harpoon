package com.harpoon.graphql;

import com.harpoon.core.Json;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/** Project-local schema snapshots. Call from a worker; credentials and URL queries are never stored. */
public final class GraphQlSchemaStore {
    public record Saved(long id, GraphQlEndpoint endpoint, Instant fetchedAt) {
        @Override public String toString() { return endpoint.display()+" — "+fetchedAt; }
    }
    private final Path file;
    public GraphQlSchemaStore(Path project) { file=project.resolve("graphql-schemas.db"); }
    private Connection open() throws Exception {
        Files.createDirectories(file.toAbsolutePath().getParent());
        Connection db=DriverManager.getConnection("jdbc:sqlite:"+file.toAbsolutePath());
        try (var s=db.createStatement()) {
            s.execute("PRAGMA busy_timeout=5000");
            s.execute("PRAGMA journal_mode=WAL");
            int version;
            try (var r=s.executeQuery("PRAGMA user_version")) { version=r.getInt(1); }
            if (version>1) throw new SQLException("Unsupported GraphQL schema store version");
            s.execute("""
                    CREATE TABLE IF NOT EXISTS schemas (
                    id INTEGER PRIMARY KEY, host TEXT NOT NULL, port INTEGER NOT NULL, tls INTEGER NOT NULL,
                    path TEXT NOT NULL, fetched_at TEXT NOT NULL, schema_json TEXT NOT NULL,
                    UNIQUE(host,port,tls,path))""");
            if (version==0) s.execute("PRAGMA user_version=1");
            return db;
        } catch (Exception e) { db.close(); throw e; }
    }
    public Saved save(GraphQlEndpoint endpoint, Instant date, GraphQlSchema schema) throws Exception {
        GraphQlEndpoint safe=endpoint.withoutQuery();
        String json=schema.toJson();
        if (json.getBytes(java.nio.charset.StandardCharsets.UTF_8).length>Json.MAX_BYTES)
            throw new IllegalArgumentException("Schema exceeds storage limit");
        try (var db=open(); var s=db.prepareStatement("""
                INSERT INTO schemas(host,port,tls,path,fetched_at,schema_json) VALUES(?,?,?,?,?,?)
                ON CONFLICT(host,port,tls,path) DO UPDATE SET fetched_at=excluded.fetched_at,schema_json=excluded.schema_json
                RETURNING id""")) {
            s.setString(1,safe.host()); s.setInt(2,safe.port()); s.setInt(3,safe.tls()?1:0);
            s.setString(4,safe.path()); s.setString(5,date.toString()); s.setString(6,json);
            try (var rows=s.executeQuery()) { rows.next(); return new Saved(rows.getLong(1),safe,date); }
        }
    }
    public List<Saved> list() throws Exception {
        List<Saved> out=new ArrayList<>();
        try (var db=open(); var s=db.createStatement(); var rows=s.executeQuery("SELECT id,host,port,tls,path,fetched_at FROM schemas ORDER BY fetched_at DESC LIMIT 200")) {
            while (rows.next()) out.add(new Saved(rows.getLong(1),new GraphQlEndpoint(rows.getString(2),rows.getInt(3),rows.getInt(4)!=0,rows.getString(5)),Instant.parse(rows.getString(6))));
        }
        return List.copyOf(out);
    }
    public GraphQlSchema load(long id) throws Exception {
        try (var db=open(); var s=db.prepareStatement("SELECT schema_json FROM schemas WHERE id=? AND length(CAST(schema_json AS BLOB))<=?")) {
            s.setLong(1,id); s.setInt(2,Json.MAX_BYTES);
            try (var rows=s.executeQuery()) {
                if (!rows.next()) throw new IllegalArgumentException("Saved schema missing or oversized");
                return GraphQlSchema.parseIntrospection(Json.parse(rows.getString(1)));
            }
        }
    }
    public void delete(long id) throws Exception {
        try (var db=open(); var s=db.prepareStatement("DELETE FROM schemas WHERE id=?")) { s.setLong(1,id); s.executeUpdate(); }
    }
}
