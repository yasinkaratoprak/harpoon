package com.harpoon.graphql;

import com.harpoon.core.UpstreamProxyConfig;
import org.junit.jupiter.api.Test;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import static org.junit.jupiter.api.Assertions.*;

class GraphQlTransportTest {
    @SuppressWarnings("try") // Explicitly tests close() mid-block before asserting socket EOF
    @Test void cancelClosesTheInflightSocketAndRejectsLaterSends() throws Exception {
        try (var server=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"));
             var transport=new GraphQlTransport(UpstreamProxyConfig.none())) {
            server.setSoTimeout(3000);
            CompletableFuture<byte[]> result=transport.send("127.0.0.1",server.getLocalPort(),false,
                    "POST /graphql HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            try (var socket=server.accept()) {
                socket.setSoTimeout(3000);
                var input=socket.getInputStream();
                int state=0;
                while (state<4) {
                    int b=input.read(); assertNotEquals(-1,b);
                    state=b==(state%2==0?'\r':'\n')?state+1:0;
                }
                transport.close();
                assertEquals(-1,input.read(),"Cancel should close the actual TCP socket");
                assertThrows(java.util.concurrent.ExecutionException.class,() -> result.get(3,TimeUnit.SECONDS));
            }
            assertTrue(transport.send("127.0.0.1",server.getLocalPort(),false,new byte[0]).isCompletedExceptionally());
        }
    }

    @Test void theProjectsTlsProfilesApply(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        var contexts=new com.harpoon.core.TlsContexts();
        contexts.configureLeniently(java.util.List.of(new com.harpoon.core.TlsProfile("gql.test","Any",null,"",dir.resolve("gone.p12").toString(),false)),null);
        try (var transport=new GraphQlTransport(UpstreamProxyConfig.none(),null,contexts)) {
            var error=assertThrows(java.util.concurrent.ExecutionException.class,() -> transport.send("gql.test",443,true,
                    "POST /graphql HTTP/1.1\r\nHost: gql.test\r\nContent-Length: 0\r\n\r\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII)).get(5,TimeUnit.SECONDS));
            assertEquals(contexts.unavailable("gql.test"),error.getCause().getMessage(),"the unavailable profile refuses instead of a default trust-all send");
        }
    }
}
