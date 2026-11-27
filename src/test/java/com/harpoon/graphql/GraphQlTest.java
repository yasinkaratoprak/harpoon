package com.harpoon.graphql;

import com.harpoon.core.Entry;
import com.harpoon.core.HttpParts;
import com.harpoon.core.Json;
import com.harpoon.core.Scope;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;

class GraphQlTest {
    @TempDir Path project;
    static byte[] fixture() throws Exception {
        try (var in=GraphQlTest.class.getResourceAsStream("schema.json")) { return in.readAllBytes(); }
    }
    static GraphQlSchema schema() throws Exception { return GraphQlSchema.parseIntrospection(Json.parse(fixture())); }
    static Entry entry(String method,String request,String response) {
        return new Entry(1,0,false,"example.test",80,method,"/graphql",200,
                (method+" /graphql HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\n\r\n"+request).getBytes(StandardCharsets.UTF_8),
                response==null?null:wire(response),0);
    }
    static byte[] wire(String body) {
        return ("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"+body).getBytes(StandardCharsets.UTF_8);
    }
    @Test void passiveDetectionPositiveFixtures() {
        for (String body:List.of("{\"query\":\"{ user { id } }\"}","{\"operationName\":\"User\",\"variables\":{\"id\":1}}",
                "[{\"query\":\"{__typename}\"},{\"query\":\"{version}\"}]"))
            assertTrue(GraphQlDetector.possible(entry("POST",body,null)));
        assertTrue(GraphQlDetector.possible(entry("GET","","{\"data\":{\"user\":null}}")));
        assertTrue(GraphQlDetector.possible(entry("GET","","{\"errors\":[{\"message\":\"Unknown field\"}]}")));
        assertTrue(GraphQlDetector.possible(entry("GET","","{\"data\":null,\"errors\":[{\"message\":\"Denied\"}]}")));
    }
    @Test void passiveDetectionNegativeFixtures() {
        for (String body:List.of("{}","{\"query\":123}","{\"message\":\"graphql\"}","not json","[]","<html>query data errors</html>"))
            assertFalse(GraphQlDetector.possible(entry("POST",body,null)));
        assertFalse(GraphQlDetector.possible(entry("GET","{\"query\":\"{__typename}\"}","{\"data\":123}")));
        assertFalse(GraphQlDetector.possible(entry("GET","","{\"errors\":\"message\"}")));
        assertFalse(GraphQlDetector.possible(entry("GET","","{\"errors\":[42]}")));
        assertFalse(GraphQlDetector.possible(entry("POST","x".repeat(GraphQlDetector.MAX_DETECTION_BYTES),null)));
    }
    @Test void parsesRealisticSchemaAndRejectsInvalidOrUnavailableResults() throws Exception {
        var schema=schema();
        assertEquals("Query",schema.queryType()); assertEquals("Mutation",schema.mutationType());
        assertEquals(12,schema.types().size());
        assertEquals(List.of("USER","ADMIN"),schema.types().get("Role").enumValues());
        var friends=schema.types().get("User").fields().get(3);
        assertEquals("[User!]!",friends.type().syntax());
        assertEquals("Int",friends.args().getFirst().type().syntax());
        assertTrue(friends.args().getFirst().hasDefault());
        assertEquals(schema,GraphQlSchema.parseIntrospection(Json.parse(schema.toJson())));
        assertFalse(schema.toJson().contains("server-extension"));
        var error=assertThrows(IllegalArgumentException.class,() -> GraphQlSchema.parseIntrospection(Json.parse("{\"errors\":[{\"message\":\"introspection disabled password=secret\"}]}")));
        assertTrue(error.getMessage().contains("may be disabled")); assertFalse(error.getMessage().contains("secret"));
        String bad=new String(fixture(),StandardCharsets.UTF_8).replace("\"name\": \"Query\"","\"name\": \"Query { injected }\"");
        assertThrows(IllegalArgumentException.class,() -> GraphQlSchema.parseIntrospection(Json.parse(bad)));
    }
    @Test void buildsNestedQueriesMutationsVariablesAndBatches() throws Exception {
        var draft=GraphQlQueryBuilder.build(schema(),"query",List.of(List.of("user","id"),List.of("user","name"),List.of("version")));
        assertEquals("query HarpoonOperation($v0: ID!) { user(id: $v0) { id name } version }",draft.query());
        assertTrue(draft.variables().containsKey("v0")); assertNull(draft.variables().get("v0"));
        var payload=Json.parse(Json.write(draft.payload()));
        assertEquals(draft.query(),payload.path("query").asText());
        assertEquals(3,Json.parse(Json.write(GraphQlQueryBuilder.batch(draft,3))).size());
        var mutation=GraphQlQueryBuilder.build(schema(),"mutation",List.of(List.of("createUser","id")));
        assertEquals("mutation HarpoonOperation($v0: UserInput!) { createUser(input: $v0) { id } }",mutation.query());
        assertTrue(GraphQlQueryBuilder.build(schema(),"query",List.of(List.of("user"))).query().contains("{ __typename }"));
        assertThrows(IllegalArgumentException.class,() -> GraphQlQueryBuilder.build(schema(),"query",List.of(List.of("version","bad"))));
        assertThrows(IllegalArgumentException.class,() -> GraphQlQueryBuilder.build(schema(),"subscription",List.of(List.of("version"))));
        assertThrows(IllegalArgumentException.class,() -> GraphQlQueryBuilder.build(schema(),"query",List.of(List.of("x) { injected"))));
        assertThrows(IllegalArgumentException.class,() -> GraphQlQueryBuilder.aliases(21));
    }
    @Test void storeSurvivesReopenAndOmitsCredentialsAndQuerySecrets() throws Exception {
        var store=new GraphQlSchemaStore(project);
        var endpoint=new GraphQlEndpoint("example.test",443,true,"/graphql?api_key=secret");
        var saved=store.save(endpoint,Instant.parse("2026-11-02T10:00:00Z"),schema());
        assertEquals("/graphql",saved.endpoint().path());
        var reopened=new GraphQlSchemaStore(project);
        assertEquals(saved,reopened.list().getFirst()); assertEquals(schema(),reopened.load(saved.id()));
        assertEquals(saved.id(),store.save(endpoint,Instant.now(),schema()).id());
        try (var db=java.sql.DriverManager.getConnection("jdbc:sqlite:"+project.resolve("graphql-schemas.db")); var statement=db.createStatement()) {
            try (var row=statement.executeQuery("PRAGMA user_version")) { assertEquals(1,row.getInt(1)); }
            try (var row=statement.executeQuery("PRAGMA journal_mode")) { assertEquals("wal",row.getString(1)); }
            try (var row=statement.executeQuery("SELECT path,schema_json FROM schemas")) {
                assertFalse(row.getString(1).contains("secret")); assertFalse(row.getString(2).contains("server-extension"));
            }
        }
        store.delete(saved.id()); assertTrue(reopened.list().isEmpty());
    }
    @Test void clientRequiresScopeAndRecordsOnlyExplicitExchanges() throws Exception {
        Scope scope=new Scope(); AtomicInteger sends=new AtomicInteger();
        byte[] fixtureResponse=wire(new String(fixture(),StandardCharsets.UTF_8));
        var evidence=new java.util.ArrayList<Entry>();
        var client=new GraphQlClient((h,p,t,request) -> { sends.incrementAndGet(); return CompletableFuture.completedFuture(fixtureResponse); },scope,evidence::add);
        var endpoint=new GraphQlEndpoint("example.test",80,false,"/graphql");
        assertThrows(IllegalArgumentException.class,() -> client.introspect(endpoint,null)); assertEquals(0,sends.get());
        scope.add("example.test"); assertEquals(schema(),client.introspect(endpoint,null));
        assertEquals(1,sends.get()); assertEquals(1,evidence.size());
        String body=HttpParts.parseRequest(evidence.getFirst().request()).body();
        assertTrue(Json.parse(body).path("query").asText().contains("__schema"));
    }
    @Test void aliasProbeIsBoundedInformationalAndRechecksScope() throws Exception {
        Scope scope=new Scope(); scope.add("example.test"); AtomicInteger sends=new AtomicInteger();
        var client=new GraphQlClient((h,p,t,request) -> {
            int n=sends.incrementAndGet();
            return CompletableFuture.completedFuture(wire(n==1?"{\"data\":{\"__typename\":\"Query\"}}":"{\"data\":{\"p0\":\"Query\",\"p1\":\"Query\"}}"));
        },scope,e -> { });
        var endpoint=new GraphQlEndpoint("example.test",80,false,"/graphql");
        long start=System.nanoTime(); var result=client.probe(endpoint,null,2);
        assertEquals(2,sends.get()); assertEquals(2,result.returnedAliases()); assertTrue(result.summary().startsWith("Informational"));
        assertTrue(System.nanoTime()-start>=450_000_000L);
        assertThrows(IllegalArgumentException.class,() -> client.probe(endpoint,null,100)); assertEquals(2,sends.get());
        var changing=new GraphQlClient((h,p,t,request) -> CompletableFuture.completedFuture(wire("{}")),scope,e -> scope.remove("example.test"));
        assertThrows(IllegalArgumentException.class,() -> changing.probe(endpoint,null,2));
    }
    @Test void cancellationStopsAnInflightOperationAndPreventsSecondProbeRequest() throws Exception {
        Scope scope=new Scope(); scope.add("example.test"); AtomicInteger sends=new AtomicInteger();
        var inflight=new CompletableFuture<byte[]>(); var started=new java.util.concurrent.CountDownLatch(1);
        var client=new GraphQlClient((h,p,t,request) -> { sends.incrementAndGet(); started.countDown(); return inflight; },scope,e -> { });
        var done=new CompletableFuture<Throwable>();
        Thread task=Thread.ofVirtual().start(() -> {
            try { client.probe(new GraphQlEndpoint("example.test",80,false,"/graphql"),null,3); done.complete(null); }
            catch (Exception e) { done.complete(e); }
        });
        assertTrue(started.await(2,java.util.concurrent.TimeUnit.SECONDS)); task.interrupt();
        assertInstanceOf(InterruptedException.class,done.get(2,java.util.concurrent.TimeUnit.SECONDS));
        assertTrue(inflight.isCancelled()); assertEquals(1,sends.get());
    }
    @Test void jsonCodecRejectsOversizeDepthDuplicatesAndTrailingInput() {
        assertThrows(IllegalArgumentException.class,() -> Json.parse("[".repeat(65)+"0"+"]".repeat(65)));
        assertThrows(IllegalArgumentException.class,() -> Json.parse("{\"query\":1,\"query\":2}"));
        assertThrows(IllegalArgumentException.class,() -> Json.parse("{} {}"));
        assertThrows(IllegalArgumentException.class,() -> Json.parse(new byte[Json.MAX_BYTES+1]));
        assertFalse(assertThrows(IllegalArgumentException.class,() -> Json.parse("password secret invalid")).getMessage().contains("secret"));
    }
}
