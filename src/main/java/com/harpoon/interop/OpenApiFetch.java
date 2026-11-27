package com.harpoon.interop;

import com.harpoon.core.*;
import java.io.*;
import java.net.*;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.*;

/** One explicit bounded fetch. Redirects and remote references never cause extra requests. */
public final class OpenApiFetch {
    private OpenApiFetch() { }
    public static CompletableFuture<OpenApiImporter.Document> fetch(URI uri,ScopeGuard guard) {
        if(uri==null||uri.getHost()==null||!("http".equals(uri.getScheme())||"https".equals(uri.getScheme()))||uri.getRawUserInfo()!=null||uri.getFragment()!=null)
            return CompletableFuture.failedFuture(new IllegalArgumentException("Enter an HTTP(S) document URL without credentials or fragments"));
        int port=uri.getPort()<0?(uri.getScheme().equals("https")?443:80):uri.getPort();
        if(port<1||port>65535)return CompletableFuture.failedFuture(new IllegalArgumentException("Invalid URL port"));
        if(guard!=null){var decision=guard.check(ScopeGuard.Source.REQUESTER,uri.getHost(),port,null);if(!decision.allowed())return CompletableFuture.failedFuture(new ScopeGuard.BlockedException(decision));}
        CompletableFuture<OpenApiImporter.Document> result=new CompletableFuture<>();AtomicReference<HttpURLConnection> active=new AtomicReference<>();
        Thread worker=Thread.ofVirtual().name("openapi-document-fetch").start(()->{
            try {
                HttpURLConnection connection=(HttpURLConnection)uri.toURL().openConnection(Proxy.NO_PROXY);active.set(connection);
                if(result.isCancelled())return;
                connection.setConnectTimeout(15000);connection.setReadTimeout(15000);connection.setInstanceFollowRedirects(false);
                connection.setRequestProperty("Accept","application/json, application/yaml, text/yaml, */*");connection.setRequestProperty("Accept-Encoding","identity");
                // Match Harpoon's default lab-target policy, without modifying JVM-wide TLS defaults.
                if(connection instanceof HttpsURLConnection https){SSLContext context=SSLContext.getInstance("TLS");context.init(null,new TrustManager[]{new X509TrustManager(){public X509Certificate[] getAcceptedIssuers(){return new X509Certificate[0];}public void checkClientTrusted(X509Certificate[] chain,String auth){}public void checkServerTrusted(X509Certificate[] chain,String auth){}}},new SecureRandom());https.setSSLSocketFactory(context.getSocketFactory());https.setHostnameVerifier((host,session)->true);}
                int status=connection.getResponseCode();if(status<200||status>=300)throw new IOException("Document fetch returned HTTP "+status+"; redirects are not followed");
                if(connection.getContentLengthLong()>Json.MAX_BYTES)throw new IOException("OpenAPI document exceeds 8 MiB");
                try(InputStream input=connection.getInputStream()){byte[] bytes=input.readNBytes(Json.MAX_BYTES+1);if(!result.isCancelled())result.complete(OpenApiImporter.parse(bytes));}
            } catch(Exception ex){if(!result.isDone())result.completeExceptionally(ex instanceof IllegalArgumentException?ex:new IOException("Document fetch failed or exceeded its limits"));}
            finally{HttpURLConnection connection=active.getAndSet(null);if(connection!=null)connection.disconnect();}
        });
        result.orTimeout(30,TimeUnit.SECONDS).whenComplete((value,error)->{
            if(error!=null){worker.interrupt();Thread.ofVirtual().start(()->{HttpURLConnection connection=active.getAndSet(null);if(connection!=null)connection.disconnect();});}
        });return result;
    }
}
