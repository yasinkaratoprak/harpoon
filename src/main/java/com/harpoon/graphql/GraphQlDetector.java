package com.harpoon.graphql;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.Entry;
import com.harpoon.core.HttpParts;
import com.harpoon.core.Json;
import com.harpoon.core.RawHttp;
import java.nio.charset.StandardCharsets;

/** Passive heuristic only: possible GraphQL is not evidence of a vulnerability. No traffic. */
public final class GraphQlDetector {
    // Detection stays cheap even for large history bodies; schema parsing has a separate 8 MiB cap.
    public static final int MAX_DETECTION_BYTES = 256 * 1024;
    private GraphQlDetector() { }

    public static boolean possible(Entry entry) {
        if (entry == null) return false;
        try {
            byte[] request = entry.request();
            if (request != null && request.length <= MAX_DETECTION_BYTES) {
                var parts = HttpParts.parseRequest(request);
                if (parts.method().equalsIgnoreCase("POST")) {
                    JsonNode node = Json.parse(parts.body().getBytes(StandardCharsets.ISO_8859_1));
                    if (requestShape(node)) return true;
                }
            }
        } catch (IllegalArgumentException ignored) { }
        try {
            byte[] response = entry.response();
            if (response != null && response.length <= MAX_DETECTION_BYTES) {
                return responseShape(Json.parse(RawHttp.toView(response, true).bodyBytes()));
            }
        } catch (IllegalArgumentException ignored) { }
        return false;
    }

    private static boolean requestShape(JsonNode node) {
        if (node.isArray()) return !node.isEmpty() && node.size() <= 20 && all(node, true);
        if (!node.isObject()) return false;
        return node.path("query").isTextual()
                || node.path("operationName").isTextual()
                || node.path("variables").isObject();
    }

    private static boolean responseShape(JsonNode node) {
        if (node.isArray()) return !node.isEmpty() && node.size() <= 20 && all(node, false);
        return node.isObject() && ((node.has("data") && (node.path("data").isObject() || node.path("data").isNull()))
                || (node.path("errors").isArray() && !node.path("errors").isEmpty()
                && node.path("errors").get(0).path("message").isTextual()));
    }

    private static boolean all(JsonNode node, boolean request) {
        for (JsonNode item : node) if (!(request ? requestShape(item) : responseShape(item))) return false;
        return true;
    }
}
