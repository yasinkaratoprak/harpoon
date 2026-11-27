package com.harpoon.graphql;

import com.harpoon.core.Entry;
import com.harpoon.core.Json;
import com.harpoon.core.RawHttp;
import com.harpoon.core.RequestSender;
import com.harpoon.core.Scope;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/** User-driven operations only. Run on a worker; each exchange rechecks scope. No redirects/retries. */
public final class GraphQlClient {
    public record ProbeEvidence(int count, int baselineStatus, int aliasStatus, int returnedAliases,
                                int errors, long baselineMillis, long aliasMillis, boolean jsonResponse) {
        public String summary() {
            return "Informational: __typename baseline HTTP "+baselineStatus+" ("+baselineMillis+" ms); "
                    +count+" aliases HTTP "+aliasStatus+" ("+aliasMillis+" ms), "+returnedAliases
                    +" returned aliases, "+errors+" GraphQL errors"+(jsonResponse ? "." : "; non-JSON response.")
                    +" This does not establish a vulnerability or a server limit.";
        }
    }
    private final RequestSender sender;
    private final Scope scope;
    private final Consumer<Entry> evidence;
    /** Reuse one gate across operations so cancelling/restarting cannot bypass the rate bound. */
    public static final class RateGate {
        private long lastSend;
        private synchronized void await() throws InterruptedException {
            long remaining=500_000_000L-(System.nanoTime()-lastSend);
            if (lastSend!=0 && remaining>0) TimeUnit.NANOSECONDS.sleep(remaining);
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            lastSend=System.nanoTime();
        }
    }
    private final RateGate gate;
    public GraphQlClient(RequestSender sender, Scope scope, Consumer<Entry> evidence) {
        this(sender,scope,evidence,new RateGate());
    }
    public GraphQlClient(RequestSender sender, Scope scope, Consumer<Entry> evidence, RateGate gate) {
        this.sender=sender; this.scope=scope; this.evidence=evidence; this.gate=gate;
    }
    public static String introspectionQuery() {
        try (var in=GraphQlClient.class.getResourceAsStream("introspection.graphql")) {
            if (in==null) throw new IllegalStateException("Missing introspection query");
            return new String(in.readAllBytes(),StandardCharsets.UTF_8);
        } catch (java.io.IOException e) { throw new IllegalStateException("Unable to load introspection query"); }
    }
    public GraphQlSchema introspect(GraphQlEndpoint endpoint,Entry template) throws Exception {
        Entry result=exchange(endpoint,template,Map.of("query",introspectionQuery(),"operationName","IntrospectionQuery","variables",Map.of()));
        return GraphQlSchema.parseIntrospection(Json.parse(RawHttp.toView(result.response(),true).bodyBytes()));
    }
    public ProbeEvidence probe(GraphQlEndpoint endpoint,Entry template,int count) throws Exception {
        String aliases=GraphQlQueryBuilder.aliases(count);
        Entry baseline=exchange(endpoint,template,Map.of("query","query HarpoonBaseline { __typename }"));
        Entry multiple=exchange(endpoint,template,Map.of("query",aliases));
        com.fasterxml.jackson.databind.JsonNode body=null;
        try { body=Json.parse(RawHttp.toView(multiple.response(),true).bodyBytes()); }
        catch (IllegalArgumentException ignored) { } // HTTP rejection/HTML is still useful informational evidence.
        int found=0;
        if (body!=null) for (int i=0;i<count;i++) if (body.path("data").path("p"+i).isTextual()) found++;
        return new ProbeEvidence(count,baseline.status(),multiple.status(),found,
                body!=null && body.path("errors").isArray()?body.path("errors").size():0,
                baseline.durationMillis(),multiple.durationMillis(),body!=null);
    }
    private Entry exchange(GraphQlEndpoint endpoint,Entry template,Object payload) throws Exception {
        if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
        gate.await();
        if (!scope.contains(endpoint.host())) throw new IllegalArgumentException("Endpoint is outside scope; add it explicitly in Scope first.");
        if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
        byte[] request=endpoint.request(payload,template);
        long sentAt=System.nanoTime();
        CompletableFuture<byte[]> future=sender.send(endpoint.host(),endpoint.port(),endpoint.tls(),request);
        byte[] response;
        try { response=future.get(25,TimeUnit.SECONDS); }
        catch (Exception e) { future.cancel(true); throw e; }
        if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
        if (response==null || response.length>Json.MAX_BYTES+65536) throw new IllegalArgumentException("Response exceeds GraphQL limit");
        int status=0;
        String line=new String(response,0,Math.min(response.length,256),StandardCharsets.ISO_8859_1).split("\r?\n",2)[0];
        String[] parts=line.split(" ",3);
        if (parts.length>1) { try { status=Integer.parseInt(parts[1]); } catch (NumberFormatException ignored) { } }
        Entry entry=new Entry(0,System.currentTimeMillis(),endpoint.tls(),endpoint.host(),endpoint.port(),"POST",endpoint.path(),status,
                request,response,TimeUnit.NANOSECONDS.toMillis(System.nanoTime()-sentAt));
        evidence.accept(entry);
        return entry;
    }
}
