package com.harpoon;

import com.harpoon.core.Entry;
import com.harpoon.graphql.GraphQlEndpoint;
import com.harpoon.interop.HarExporter;
import com.harpoon.interop.HarImporter;
import com.harpoon.interop.OpenApiImporter;
import com.harpoon.interop.OpenApiResolver;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ImportEdgeCasesTest {

    private static Entry har(String url, String version, String headers, String postData) {
        String har = """
                {"log":{"version":"1.2","creator":{"name":"t","version":"1"},"entries":[{"startedDateTime":"2026-01-01T00:00:00Z",
                "time":1,"cache":{},"timings":{"send":0,"wait":1,"receive":0},
                "request":{"method":"POST","url":"%s","httpVersion":"%s","cookies":[],"headers":[%s],"queryString":[],
                "headersSize":-1,"bodySize":-1%s},
                "response":{"status":200,"statusText":"OK","httpVersion":"%s","cookies":[],"headers":[],
                "content":{"size":0,"mimeType":""},"redirectURL":"","headersSize":-1,"bodySize":0}}]}}"""
                .formatted(url, version, headers, postData, version);
        return HarImporter.parse(har.getBytes(StandardCharsets.UTF_8)).getFirst();
    }

    private static String text(byte[] b) {
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    private static Entry get(String target) {
        return new Entry(1, 1, false, "a.example", 80, "GET", target, 200, new byte[0], new byte[0], 1);
    }

    @Test
    void harVersionsAreWrittenInUpperCase() {
        Entry e = har("https://a.example/", "http/1.1", "", "");
        assertTrue(text(e.request()).startsWith("POST / HTTP/1.1\r\n"), text(e.request()));
        assertTrue(text(e.response()).startsWith("HTTP/1.1 200 "), text(e.response()));
    }

    @Test
    void harIpv6HostsHaveNoBrackets() {
        Entry e = har("https://[::1]:8443/graphql", "HTTP/1.1", "", "");
        assertEquals("::1", e.host());
        assertEquals("/graphql", GraphQlEndpoint.from(e).path());
        assertEquals("::1", HarImporter.parse(HarExporter.export(List.of(e), false).getBytes(StandardCharsets.UTF_8)).getFirst().host());
    }

    @Test
    void harPortZeroIsRefused() {
        assertThrows(IllegalArgumentException.class, () -> har("http://a.example:0/", "HTTP/1.1", "", ""));
    }

    @Test
    void aDecodedHarBodyIsNotSentWithTheHeadersOfTheEncodedOne() {
        Entry e = har("https://a.example/", "HTTP/1.1", """
                {"name":"Host","value":"a.example"},{"name":"Content-Encoding","value":"gzip"},{"name":"Content-Length","value":"999"},
                {"name":"Transfer-Encoding","value":"chunked"}""", ",\"postData\":{\"mimeType\":\"text/plain\",\"text\":\"hello\"}");
        assertEquals("POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\n\r\nhello", text(e.request()));
    }

    @Test
    void repeatedYamlScalarsCannotFillTheMemory() {
        String yaml = "openapi: 3.0.3\ninfo:\n  title: &s \"" + "A".repeat(5_000) + "\"\n  version: \"1\"\nx-pad: ["
                + "*s, ".repeat(3_999) + "*s]\npaths: {}\n";      // 20 MB expanded, so that the old code fails without filling the heap
        IllegalArgumentException refused = assertTimeoutPreemptively(Duration.ofSeconds(20), () -> assertThrows(
                IllegalArgumentException.class, () -> OpenApiImporter.parse(yaml.getBytes(StandardCharsets.UTF_8))));
        assertEquals("YAML document limit exceeded", refused.getMessage());
    }

    @Test
    void aMediaTypeCannotAddHeaders() {
        var document = OpenApiImporter.parse("""
                {"openapi":"3.0.3","info":{"title":"t","version":"1"},"servers":[{"url":"http://a.example"}],"paths":{"/":{"post":{
                "requestBody":{"content":{"text/plain\\r\\nX-Injected: 1":{"example":"x"}}},"responses":{}}}}}"""
                .getBytes(StandardCharsets.UTF_8));
        var operation = document.operations().getFirst();
        assertThrows(IllegalArgumentException.class, () -> OpenApiResolver.resolve(operation, "http://a.example", Map.of(),
                operation.bodies().getFirst(), null));
    }

    @Test
    void graphQlTargetsMayUseCharactersJavaUriRefuses() {
        for (String scheme : List.of("http", "HTTP")) {
            assertEquals("/graphql?query={__typename}",
                    GraphQlEndpoint.from(get(scheme + "://a.example/graphql?query={__typename}#top")).path());
        }
        assertEquals("/?a=b/c", GraphQlEndpoint.from(get("http://a.example?a=b/c")).path());
        assertEquals("/", GraphQlEndpoint.from(get("http://a.example")).path());
    }
}
