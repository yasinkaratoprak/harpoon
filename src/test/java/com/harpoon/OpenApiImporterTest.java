package com.harpoon;

import com.harpoon.core.*;
import com.harpoon.interop.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import com.sun.net.httpserver.HttpServer;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;

class OpenApiImporterTest {
    @TempDir Path dir;
    static byte[] fixture(String name)throws Exception {try(var in=OpenApiImporterTest.class.getResourceAsStream("/openapi/"+name)){return Objects.requireNonNull(in).readAllBytes();}}
    @Test void localReferencesExamplesAndVisibleRequiredPlaceholders()throws Exception {
        var doc=OpenApiImporter.parse(fixture("petstore-30.json"));assertEquals(2,doc.operations().size());
        var single=doc.operations().get(1);assertEquals("petId",single.parameters().getFirst().name());assertEquals("en-US",single.parameters().get(1).example().asText());
        var request=OpenApiResolver.resolve(single,single.servers().getFirst().url(),Map.of(),null,null);
        assertTrue(request.path().contains("__REQUIRED_PATH_petId__"));assertTrue(request.entry().imported());assertTrue(new String(request.wire()).contains("locale: en-US"));
        var list=OpenApiResolver.resolve(doc.operations().getFirst(),"https://pets.example.test/v1",Map.of(),null,null);
        assertEquals("/v1/pets?tags=cat&tags=small%20dog",list.path());
    }
    @Test void yamlBodySchemaAndExamplesAreResolvedWithoutGuessing()throws Exception {
        var doc=OpenApiImporter.parse(fixture("orders-31.yaml"));var operation=doc.operations().getFirst();var body=operation.bodies().getFirst();
        assertEquals("object",body.schema().path("type").asText());assertEquals("INERT-ITEM",body.example().path("lines").get(0).path("sku").asText());
        var request=OpenApiResolver.resolve(operation,operation.servers().getFirst().url(),Map.of(),body,null);
        var wire=RawHttp.parseRequest(request.wire());try{assertEquals(wire.content().readableBytes(),Integer.parseInt(wire.headers().get("Content-Length")));assertTrue(wire.content().toString(StandardCharsets.UTF_8).contains("demo-customer"));}finally{wire.release();}
        var missing=new OpenApiImporter.RequestBody("application/json",true,body.schema(),null);
        var unresolved=OpenApiResolver.resolve(operation,"https://example.test",Map.of(),missing,null);assertTrue(new String(unresolved.wire()).contains("__REQUIRED_REQUEST_BODY__"));
        Path path=dir.resolve("orders.yaml");Files.write(path,fixture("orders-31.yaml"));assertEquals("Order service",OpenApiImporter.read(path).title());
    }
    @Test void serverPrecedenceAndAllParameterLocations()throws Exception {
        var doc=OpenApiImporter.parse(fixture("multiple-servers-31.json"));assertEquals(2,doc.servers().size());assertEquals("https://test.example.test/v2",doc.servers().getFirst().url());
        var account=doc.operations().getFirst();assertEquals(3,account.parameters().size());assertEquals("https://status.example.test",doc.operations().get(1).servers().getFirst().url());
        var request=OpenApiResolver.resolve(account,"http://localhost:9000/api",Map.of("path:name","a/b ?&é","header:X-Trace","inert"),null,null);
        assertEquals("/api/accounts/a%2Fb%20%3F%26%C3%A9",request.path());assertEquals(9000,request.port());assertFalse(request.tls());
        String text=new String(request.wire(),StandardCharsets.ISO_8859_1);assertTrue(text.contains("Cookie: session=test-cookie"));assertTrue(text.contains("X-Trace: inert"));
        assertThrows(IllegalArgumentException.class,()->OpenApiResolver.resolve(account,"https://example.test",Map.of("header:X-Trace","ok\r\nInjected: yes"),null,null));
    }
    private static OpenApiImporter.Operation operation(String json) {
        String doc="{\"openapi\":\"3.1.0\",\"paths\":{\"/x\":{\"post\":"+json+"}}}";
        return OpenApiImporter.parse(doc.getBytes(StandardCharsets.UTF_8)).operations().getFirst();
    }
    @Test void deepObjectParametersDoNotNeedAnExplicitExplode() {
        var operation=operation("{\"parameters\":[{\"name\":\"filter\",\"in\":\"query\",\"style\":\"deepObject\","
                +"\"schema\":{\"type\":\"object\"},\"example\":{\"role\":\"admin\",\"age\":5}}]}");
        var request=OpenApiResolver.resolve(operation,"https://example.test",Map.of(),null,null);
        assertEquals("/x?filter%5Brole%5D=admin&filter%5Bage%5D=5",request.path());
        assertEquals(java.util.List.of(),request.warnings());
    }
    @Test void openApi31TypeListsAcceptTypedArrayValues() {
        var operation=operation("{\"parameters\":[{\"name\":\"id\",\"in\":\"query\",\"schema\":{\"type\":[\"array\",\"null\"]}},"
                +"{\"name\":\"q\",\"in\":\"query\",\"schema\":{\"type\":[\"string\",\"null\"]}}]}");
        var request=OpenApiResolver.resolve(operation,"https://example.test",Map.of("query:id","[1,2]","query:q","[a"),null,null);
        assertEquals("/x?id=1&id=2&q=%5Ba",request.path());
    }
    @Test void arraysInFormBodiesRepeatTheField() {
        var operation=operation("{\"requestBody\":{\"content\":{\"application/x-www-form-urlencoded\":{\"example\":"
                +"{\"name\":\"a b\",\"tags\":[\"cat\",\"dog\"]}}}}}");
        var request=OpenApiResolver.resolve(operation,"https://example.test",Map.of(),operation.bodies().getFirst(),null);
        assertTrue(new String(request.wire(),StandardCharsets.UTF_8).endsWith("\r\n\r\nname=a%20b&tags=cat&tags=dog"));
    }
    @Test void referencesAndYamlCannotExecuteOrFetchAnything()throws Exception {
        assertThrows(IllegalArgumentException.class,()->OpenApiImporter.parse("!!java.net.URL ['https://example.test']".getBytes()));
        assertThrows(IllegalArgumentException.class,()->OpenApiImporter.parse("openapi: 3.1.0\nopenapi: 3.0.0\npaths: {}".getBytes()));
        assertThrows(IllegalArgumentException.class,()->OpenApiImporter.parse("openapi: 3.1.0\npaths: &a {}\ncomponents: *a".getBytes()));
        assertThrows(IllegalArgumentException.class,()->OpenApiImporter.parse("{\"swagger\":\"2.0\",\"paths\":{}}".getBytes()));
        try(ServerSocket trap=new ServerSocket(0)) {
            trap.setSoTimeout(150);String doc="{\"openapi\":\"3.1.0\",\"servers\":[{\"url\":\"http://127.0.0.1:"+trap.getLocalPort()+"\"}],\"paths\":{\"/x\":{\"get\":{}}}}";
            var parsed=OpenApiImporter.parse(doc.getBytes());OpenApiResolver.resolve(parsed.operations().getFirst(),parsed.servers().getFirst().url(),Map.of(),null,null);
            assertThrows(java.net.SocketTimeoutException.class,trap::accept,"Import and resolution must never send traffic");
            String remote=doc.replace("\"get\":{}","\"$ref\":\"http://127.0.0.1:"+trap.getLocalPort()+"/ref\"");
            assertThrows(IllegalArgumentException.class,()->OpenApiImporter.parse(remote.getBytes()));assertThrows(java.net.SocketTimeoutException.class,trap::accept);
        }
        String recursive="{\"openapi\":\"3.1.0\",\"paths\":{\"/x\":{\"post\":{\"requestBody\":{\"content\":{\"application/json\":{\"schema\":{\"$ref\":\"#/components/schemas/Node\"},\"example\":{\"$ref\":\"https://data-only.invalid\"}}}}}}},\"components\":{\"schemas\":{\"Node\":{\"type\":\"object\",\"properties\":{\"next\":{\"$ref\":\"#/components/schemas/Node\"}}}}}}";
        var parsed=OpenApiImporter.parse(recursive.getBytes());assertFalse(parsed.warnings().isEmpty());assertEquals("https://data-only.invalid",parsed.operations().getFirst().bodies().getFirst().example().path("$ref").asText());
    }
    @Test void handWrittenYamlKeepsResponseCodesDatesAndWordsAsWritten() {
        String yaml = """
                openapi: 3.0.3
                info: {title: Hand written, version: 1.0}
                paths:
                  /reports:
                    get:
                      parameters:
                        - {name: since, in: query, example: 2024-01-01}
                        - {name: zip, in: query, example: 01234}
                        - {name: flag, in: query, schema: {type: string, enum: [yes, no]}, example: no}
                        - {name: limit, in: query, example: 25}
                        - {name: Authorization, in: header, example: Bearer inert}
                      responses:
                        200: {description: ok}
                        404: {description: missing}
                """;
        var operation = OpenApiImporter.parse(yaml.getBytes(StandardCharsets.UTF_8)).operations().getFirst();
        var examples = operation.parameters().stream().collect(java.util.stream.Collectors.toMap(OpenApiImporter.Parameter::name, OpenApiImporter.Parameter::example));
        assertEquals("2024-01-01", examples.get("since").asText()); assertEquals("01234", examples.get("zip").asText());
        assertEquals("no", examples.get("flag").asText()); assertTrue(examples.get("limit").isInt());
        assertFalse(examples.containsKey("Authorization"), "the spec says Authorization header parameters are ignored");
        String path = OpenApiResolver.resolve(operation, "https://reports.example.test", Map.of(), null, null).path();
        assertEquals("/reports?since=2024-01-01&zip=01234&flag=no&limit=25", path);
        var error = assertThrows(IllegalArgumentException.class, () -> OpenApiImporter.parse("openapi: 3.1.0\npaths: {/a: [\n".getBytes()));
        assertTrue(error.getMessage().startsWith("Invalid YAML at line"), error.getMessage());
    }
    @Test void propertyNamesThatLookLikeKeywordsAreStillResolved() {
        String doc = "{\"openapi\":\"3.1.0\",\"paths\":{\"/m\":{\"post\":{\"requestBody\":{\"content\":{\"application/json\":{"
                + "\"schema\":{\"type\":\"object\",\"properties\":{\"value\":{\"$ref\":\"#/components/schemas/Money\"},\"default\":{\"$ref\":\"#/components/schemas/Money\"}}},"
                + "\"examples\":{\"default\":{\"$ref\":\"#/components/examples/Inert\"}}}}}}}},"
                + "\"components\":{\"schemas\":{\"Money\":{\"type\":\"object\",\"properties\":{\"amount\":{\"type\":\"integer\"}}}},"
                + "\"examples\":{\"Inert\":{\"value\":{\"value\":{\"amount\":1}}}}}}";
        var body = OpenApiImporter.parse(doc.getBytes()).operations().getFirst().bodies().getFirst();
        assertEquals("integer", body.schema().at("/properties/value/properties/amount/type").asText());
        assertEquals("integer", body.schema().at("/properties/default/properties/amount/type").asText());
        assertEquals(1, body.example().at("/value/amount").asInt());
    }
    @Test void sharedSchemasInLargeDocumentsAreExpandedOnceAndPreviewsStayBounded() {
        // 40 schemas, each referencing the next one twice: written out in full this would be 2^40 nodes.
        StringBuilder schemas = new StringBuilder();
        for (int i = 0; i < 40; i++) schemas.append(i == 0 ? "" : ",").append("\"S").append(i).append("\":{\"type\":\"object\",\"properties\":{\"a\":")
                .append(i == 39 ? "{\"type\":\"string\"}" : "{\"$ref\":\"#/components/schemas/S" + (i + 1) + "\"}").append(",\"b\":")
                .append(i == 39 ? "{\"type\":\"string\"}" : "{\"$ref\":\"#/components/schemas/S" + (i + 1) + "\"}").append("}}");
        StringBuilder paths = new StringBuilder();
        for (int i = 0; i < 3000; i++) paths.append(i == 0 ? "" : ",").append("\"/r").append(i).append("\":{\"put\":{\"requestBody\":{\"content\":{\"application/json\":{\"schema\":{\"$ref\":\"#/components/schemas/S0\"}}}}}}");
        String doc = "{\"openapi\":\"3.1.0\",\"paths\":{" + paths + "},\"components\":{\"schemas\":{" + schemas + "}}}";
        long start = System.nanoTime();
        var parsed = OpenApiImporter.parse(doc.getBytes());
        assertEquals(3000, parsed.operations().size());
        assertTrue(System.nanoTime() - start < java.util.concurrent.TimeUnit.SECONDS.toNanos(10));
        String preview = Json.writePretty(parsed.operations().getFirst().bodies().getFirst().schema(), 64 * 1024);
        assertTrue(preview.length() < 70 * 1024 && preview.endsWith("(truncated)"));
        var webhooksOnly = OpenApiImporter.parse("{\"openapi\":\"3.1.0\",\"webhooks\":{}}".getBytes());
        assertTrue(webhooksOnly.operations().isEmpty()); assertFalse(webhooksOnly.warnings().isEmpty());
    }
    @Test void onlyExplicitFetchConnectsAndScopeAndRedirectsAreRespected()throws Exception {
        AtomicInteger hits=new AtomicInteger();HttpServer server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
        byte[] document=fixture("petstore-30.json");server.createContext("/spec",exchange->{hits.incrementAndGet();exchange.sendResponseHeaders(200,document.length);exchange.getResponseBody().write(document);exchange.close();});
        server.createContext("/redirect",exchange->{hits.incrementAndGet();exchange.getResponseHeaders().add("Location","/spec");exchange.sendResponseHeaders(302,-1);exchange.close();});server.start();
        try{
            URI uri=URI.create("http://127.0.0.1:"+server.getAddress().getPort()+"/spec");Scope scope=new Scope();var guard=ScopeGuard.inMemory(scope,AuditLog.inMemory());guard.setMode(ScopeGuard.Mode.BLOCK);
            assertThrows(ExecutionException.class,()->OpenApiFetch.fetch(uri,guard).get(3,TimeUnit.SECONDS));assertEquals(0,hits.get());
            scope.add("127.0.0.1");assertEquals(2,OpenApiFetch.fetch(uri,guard).get(3,TimeUnit.SECONDS).operations().size());assertEquals(1,hits.get());
            assertThrows(ExecutionException.class,()->OpenApiFetch.fetch(uri.resolve("/redirect"),guard).get(3,TimeUnit.SECONDS));assertEquals(2,hits.get());
        }finally{server.stop(0);}
    }
}
