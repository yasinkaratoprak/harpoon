package com.harpoon.core;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

import java.io.Closeable;
import java.io.IOException;
import java.net.BindException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Küçük bir "bant dışı etkileşim" (out-of-band) dinleyicisi: token başına gelen DNS sorgularını
 * ve HTTP isteklerini kaydeder. Bu yalnızca kullanıcının kendi yetkili test ortamında, hedefin
 * bu dinleyiciye ağ üzerinden ulaşabildiği durumlarda anlamlıdır.
 *
 * <p>İki dağıtım şekli vardır:
 * <ul>
 *   <li><b>Yerel</b> (varsayılan, {@code enableRemoteApi} çağrılmazsa): aynı ağ/lab hedefleri
 *       için, Harpoon'un kendi sürecinde çalışır, DNS yanıtları {@code dnsAnswerIp} neyse ona
 *       işaret eder (varsayılan 127.0.0.1). Kimlik doğrulamalı bir API yoktur.</li>
 *   <li><b>Uzak/VPS</b> ({@code enableRemoteApi} ile): {@code OobServerMain} üzerinden
 *       kullanıcının kendi VPS'inde başsız çalışır; {@code dnsAnswerIp} o VPS'in genel IP'si
 *       olarak verilir ve {@link RemoteOobClient}'ın olayları çekebilmesi için aynı HTTP portunda
 *       bearer-anahtarlı bir {@code /api/} uç noktası açılır. Bu moddaki tek güvenlik sınırı o
 *       API anahtarıdır — internete açık bir porttur, yalnızca kullanıcının kendi VPS'i içindir,
 *       üçüncü taraflarca paylaşılan bir servis değildir.</li>
 * </ul>
 */
public final class OobServer implements OobBackend, Closeable {

    private static final String HTTP_CONTEXT = "/oob/";
    private static final String API_CONTEXT = "/api/";
    static final int MAX_TOTAL_EVENTS = 10_000;
    static final int MAX_EVENTS_PER_TOKEN = 256;

    private final String baseDomain;
    private final int dnsPort;
    private final int httpPort;
    private final String dnsAnswerIp;
    private final byte[] dnsAnswerIpBytes;
    private final String bindHost;

    private final Object eventsLock = new Object();
    private final Map<String, Deque<OobEvent>> byToken = new HashMap<>();
    private final Deque<OobEvent> all = new ArrayDeque<>();

    private DatagramSocket dnsSocket;
    private Thread dnsThread;
    private HttpServer httpServer;
    private HttpsServer apiServer;
    /** One virtual thread per connection: a client that never finishes its request holds up nobody else. */
    private ExecutorService httpExecutor;
    private volatile boolean running;
    private volatile String remoteApiKey;
    /** When set, {@code /api/*} is served only over HTTPS on {@link #apiTlsPort} (SR-02). */
    private javax.net.ssl.SSLContext apiTlsContext;
    private int apiTlsPort = -1;
    /** Kimden gelen olaylar kaydedilir (SR-10); varsayılan herkes. Dışındakiler sayılır, kaydedilmez. */
    private volatile OobAcceptFrom acceptFrom = OobAcceptFrom.ANYONE;
    private final java.util.concurrent.atomic.AtomicLong dropped = new java.util.concurrent.atomic.AtomicLong();

    /** {@code dnsAnswerIp} = "127.0.0.1" ile aynı (bugüne kadarki yerel/aynı-makine davranışı). */
    public OobServer(String baseDomain, int dnsPort, int httpPort) {
        this(baseDomain, dnsPort, httpPort, "127.0.0.1");
    }

    /**
     * @param dnsAnswerIp DNS A kaydı yanıtlarının işaret edeceği IPv4 adresi. Yerelde genelde
     *                    127.0.0.1 ya da bu makinenin LAN IP'si; VPS'te barındırılan uzak bir
     *                    dinleyicide o VPS'in genel (public) IP'si olmalıdır. Geçersiz bir adres
     *                    verilirse sessizce 127.0.0.1'e düşülür (hiçbir zaman çöküp dinlemeyi
     *                    engellemez).
     */
    public OobServer(String baseDomain, int dnsPort, int httpPort, String dnsAnswerIp) {
        this(baseDomain, dnsPort, httpPort, dnsAnswerIp, null);
    }

    /**
     * @param bindHost UDP/HTTP soketlerinin bağlanacağı yerel arayüz adresi (ör. LAN IP'si veya
     *                 {@code "127.0.0.1"}); {@code null} ise tüm arayüzler ({@code 0.0.0.0}/{@code ::})
     *                 üzerinde dinler (başsız VPS koleksiyoncusu için).
     */
    public OobServer(String baseDomain, int dnsPort, int httpPort, String dnsAnswerIp, String bindHost) {
        this.baseDomain = baseDomain;
        this.dnsPort = dnsPort;
        this.httpPort = httpPort;
        this.dnsAnswerIp = dnsAnswerIp;
        this.dnsAnswerIpBytes = parseIPv4(dnsAnswerIp);
        this.bindHost = (bindHost == null || bindHost.isBlank()) ? null : bindHost.trim();
    }

    /**
     * Bu dinleyiciyi (genelde bir VPS'te, {@code OobServerMain} ile başsız çalışırken) uzaktan
     * sorgulanabilir yapar: aynı HTTP portunda, bu anahtarla bir {@code Authorization: Bearer
     * <apiKey>} başlığı istenen {@code /api/health} ve {@code /api/events} uç noktalarını açar.
     * {@link #start()}'tan ÖNCE çağrılmalıdır. Yerel/aynı-makine kullanımında hiç çağrılmazsa
     * bu uç noktalar hiç kaydedilmez (saldırı yüzeyi bugünküyle birebir aynı kalır).
     */
    public synchronized void enableRemoteApi(String apiKey) {
        if (apiKey == null || apiKey.isBlank()) {
            throw new IllegalArgumentException("apiKey is required");
        }
        if (running) {
            throw new IllegalStateException("enableRemoteApi() must be called before start()");
        }
        this.remoteApiKey = apiKey;
    }

    /**
     * Serves the remote API over HTTPS on its own port instead of on the plain HTTP callback port
     * (SR-02). The callback port keeps answering {@code /oob/<token>} over plain HTTP, because that
     * is what targets call. Must be called before {@link #start()}, together with
     * {@link #enableRemoteApi(String)}.
     *
     * @param port    TCP port for the HTTPS API (0 picks a free port; see {@link #apiPort()})
     * @param context server TLS context, for example from {@link OobTls#loadOrCreateServerIdentity}
     */
    public synchronized void enableApiTls(int port, javax.net.ssl.SSLContext context) {
        if (running) {
            throw new IllegalStateException("enableApiTls() must be called before start()");
        }
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("API port out of range: " + port);
        }
        this.apiTlsContext = java.util.Objects.requireNonNull(context, "context");
        this.apiTlsPort = port;
    }

    /** Port of the HTTPS API while running (useful when started with port 0), or -1 if there is none. */
    public synchronized int apiPort() {
        return apiServer != null ? apiServer.getAddress().getPort() : -1;
    }

    @Override
    public synchronized void start() throws IOException {
        if (running) {
            throw new IllegalStateException("OOB listener is already running");
        }
        fellBack = false;
        InetAddress bindAddr = resolveBindAddress();
        try {
            dnsSocket = bindAddr == null
                    ? new DatagramSocket(dnsPort)
                    : new DatagramSocket(new InetSocketAddress(bindAddr, dnsPort));
        } catch (BindException e) {
            if (bindAddr != null && !bindAddr.isLoopbackAddress()) {
                // Kullanıcının verdiği IP bu makinedeki bir yerel arayüze ait değilse (ör. dış NAT IP'si),
                // tüm dünyaya açmak yerine güvenli biçimde loopback'e düş.
                bindAddr = InetAddress.getLoopbackAddress();
                fellBack = true;
                dnsSocket = new DatagramSocket(new InetSocketAddress(bindAddr, dnsPort));
            } else {
                throw e;
            }
        }
        dnsThread = new Thread(this::dnsLoop, "harpoon-oob-dns");
        dnsThread.setDaemon(true);
        dnsThread.start();

        try {
            InetSocketAddress httpBind = bindAddr == null
                    ? new InetSocketAddress(httpPort)
                    : new InetSocketAddress(bindAddr, httpPort);
            httpServer = HttpServer.create(httpBind, 0);
            httpServer.createContext(HTTP_CONTEXT, this::handleHttp);
            if (remoteApiKey != null && apiTlsContext == null) {
                httpServer.createContext(API_CONTEXT, this::handleApi);
            }
            httpExecutor = Executors.newThreadPerTaskExecutor(
                    Thread.ofVirtual().name("harpoon-oob-http-", 0).factory());
            httpServer.setExecutor(httpExecutor);
            if (remoteApiKey != null && apiTlsContext != null) {
                InetSocketAddress apiBind = bindAddr == null
                        ? new InetSocketAddress(apiTlsPort)
                        : new InetSocketAddress(bindAddr, apiTlsPort);
                apiServer = HttpsServer.create(apiBind, 0);
                apiServer.setHttpsConfigurator(new HttpsConfigurator(apiTlsContext));
                apiServer.createContext(API_CONTEXT, this::handleApi);
                apiServer.setExecutor(httpExecutor);
            }
            httpServer.start();
            if (apiServer != null) {
                apiServer.start();
            }
        } catch (IOException | RuntimeException e) {
            // HTTP tarafı başlamadıysa (ör. port meşgul) DNS tarafını da kapat; yarım-açık bir
            // soket/thread sızıntısıyla kalmayalım.
            dnsSocket.close();
            dnsThread.interrupt();
            if (httpServer != null) {
                try {
                    httpServer.stop(0);
                } catch (RuntimeException stopFailure) {
                    e.addSuppressed(stopFailure);
                }
            }
            if (apiServer != null) {
                try {
                    apiServer.stop(0);
                } catch (RuntimeException stopFailure) {
                    e.addSuppressed(stopFailure);
                }
            }
            stopHttpExecutor();
            dnsSocket = null;
            dnsThread = null;
            httpServer = null;
            apiServer = null;
            if (e instanceof IOException io) {
                throw io;
            }
            throw (RuntimeException) e;
        }

        running = true;
    }

    /** The configured address is not on this computer, so the listener is on loopback: URLs have to say so. */
    private volatile boolean fellBack;

    private InetAddress resolveBindAddress() {
        if (bindHost == null) {
            return null;
        }
        try {
            return InetAddress.getByName(bindHost);
        } catch (IOException e) {
            fellBack = true;
            return InetAddress.getLoopbackAddress();
        }
    }

    /** Bağlanmak üzere yapılandırılan yerel arayüz adresi ({@code null} ise tüm arayüzler). */
    public String bindHost() {
        return bindHost;
    }

    /**
     * Gerçekten dinlenen adres: çalışırken HTTP soketinin yerel adresi (verilen IP bu makinede yoksa loopback'e
     * düşülmüş olabilir), dururken yapılandırılan adres. {@code null}: tüm arayüzler.
     */
    public synchronized String boundAddress() {
        if (httpServer != null && httpServer.getAddress() != null) {
            InetAddress a = httpServer.getAddress().getAddress();
            return a == null || a.isAnyLocalAddress() ? null : a.getHostAddress();
        }
        return bindHost;
    }

    /**
     * Yerel dinleyicinin bağlanacağı adres: kapsam yalnızca loopback hedefleri içeriyorsa loopback (LAN'daki hiçbir
     * makine ulaşamaz), değilse {@code lanHost}.
     */
    public static String bindHostFor(Scope scope, String lanHost) {
        return scope != null && scope.isLoopbackOnly() ? "127.0.0.1" : lanHost;
    }

    /** Kimden gelen olayların kaydedileceği; çalışırken de değiştirilebilir. {@code null} = herkes. */
    public void setAcceptFrom(OobAcceptFrom accept) {
        this.acceptFrom = accept == null ? OobAcceptFrom.ANYONE : accept;
    }

    public OobAcceptFrom acceptFrom() {
        return acceptFrom;
    }

    /** Kaynağı "accept from" listesinin dışında olduğu için kaydedilmeyen olayların sayısı. */
    public long droppedEvents() {
        return dropped.get();
    }

    /** Olay kaydedilebilir mi; değilse sayar. Ağa verilen yanıt değişmez (filtrelendiği dışarıdan anlaşılmasın). */
    private boolean accepted(String sourceAddress) {
        if (acceptFrom.accepts(sourceAddress)) {
            return true;
        }
        dropped.incrementAndGet();
        return false;
    }

    @Override
    public synchronized void stop() {
        running = false;
        if (dnsSocket != null) {
            dnsSocket.close();
        }
        if (dnsThread != null) {
            dnsThread.interrupt();
        }
        if (httpServer != null) {
            httpServer.stop(0);
        }
        if (apiServer != null) {
            apiServer.stop(0);
        }
        stopHttpExecutor();
        dnsSocket = null;
        dnsThread = null;
        httpServer = null;
        apiServer = null;
    }

    private void stopHttpExecutor() {
        if (httpExecutor != null) {
            httpExecutor.shutdownNow();
            httpExecutor = null;
        }
    }

    @Override
    public boolean isRunning() {
        return running;
    }

    @Override
    public String baseDomain() {
        return baseDomain;
    }

    @Override
    public int dnsPort() {
        return dnsPort;
    }

    @Override
    public int httpPort() {
        return httpPort;
    }

    /** DNS A kaydı yanıtlarının işaret ettiği (kurucuda verilen, ham) IPv4 adresi. */
    public String dnsAnswerIp() {
        return dnsAnswerIp;
    }

    /** Uzak API etkin mi (bkz. {@link #enableRemoteApi}) — yalnızca testler/tanılama için. */
    public boolean remoteApiEnabled() {
        return remoteApiKey != null;
    }

    @Override
    public String newToken() {
        return OobTokens.generate();
    }

    /**
     * The address the local listener binds to and puts in its callback URLs: the machine's own address when its host
     * name resolves to one, otherwise a private (site-local) IPv4 address of an active interface, preferring the one
     * the system routes outbound traffic through. Loopback is the last resort only, because a lab target in a
     * container or on another host cannot call back to {@code 127.0.0.1}. A public address is never picked here.
     *
     * @param localHost  what {@code InetAddress.getLocalHost()} returned, or {@code null} when it failed
     * @param outbound   the local address of the default route, or {@code null} when unknown
     * @param interfaces addresses of the active, non-loopback interfaces, in interface order
     */
    public static String pickBindHost(java.net.InetAddress localHost, java.net.InetAddress outbound,
                                      List<java.net.InetAddress> interfaces) {
        if (localHost != null && !localHost.isLoopbackAddress() && !localHost.isAnyLocalAddress()) {
            return localHost.getHostAddress();
        }
        if (privateIpv4(outbound)) {
            return outbound.getHostAddress();
        }
        if (interfaces != null) {
            for (java.net.InetAddress a : interfaces) {
                if (privateIpv4(a)) {
                    return a.getHostAddress();
                }
            }
        }
        return "127.0.0.1";
    }

    private static boolean privateIpv4(java.net.InetAddress a) {
        return a instanceof java.net.Inet4Address && a.isSiteLocalAddress();
    }

    /** token + "." + baseDomain — DNS tabanlı testler için kullanılacak hostname. */
    @Override
    public String dnsHost(String token) {
        return token + "." + baseDomain;
    }

    /**
     * "http://" + host + ":" + httpPort + "/oob/" + token — HTTP tabanlı testler için URL. Host, bu dinleyici belirli
     * bir adrese bağlandıysa o adrestir (URL dinlenen yeri göstersin); değilse çağıranın verdiği {@code bindHost}.
     */
    @Override
    public String httpUrl(String bindHost, String token) {
        String host = fellBack ? boundAddress() : this.bindHost != null ? this.bindHost : bindHost;
        if (host != null && host.indexOf(':') >= 0 && !host.startsWith("[")) {
            host = "[" + host + "]";   // IPv6 literal URL'de köşeli parantez ister
        }
        return "http://" + host + ":" + httpPort + HTTP_CONTEXT + token;
    }

    /** Belirli bir token için kaydedilmiş olayları zaman sırasıyla döner. */
    @Override
    public List<OobEvent> events(String token) {
        synchronized (eventsLock) {
            Deque<OobEvent> q = byToken.get(token);
            return q == null ? List.of() : List.copyOf(q);
        }
    }

    /** Tüm tokenlar için kaydedilmiş tüm olayları (en yeni en sonda) döner. */
    @Override
    public List<OobEvent> allEvents() {
        synchronized (eventsLock) {
            return List.copyOf(all);
        }
    }

    @Override
    public void clear() {
        synchronized (eventsLock) {
            byToken.clear();
            all.clear();
        }
    }

    @Override
    public synchronized void close() {
        stop();
    }

    private void addEvent(OobEvent event) {
        synchronized (eventsLock) {
            if (all.size() >= MAX_TOTAL_EVENTS) {
                OobEvent oldest = all.pollFirst();
                if (oldest != null) {
                    Deque<OobEvent> tq = byToken.get(oldest.token());
                    if (tq != null) {
                        if (oldest.equals(tq.peekFirst())) {
                            tq.pollFirst();
                        } else {
                            tq.removeFirstOccurrence(oldest);
                        }
                        if (tq.isEmpty()) {
                            byToken.remove(oldest.token());
                        }
                    }
                }
            }
            all.addLast(event);
            Deque<OobEvent> tokenQueue = byToken.computeIfAbsent(event.token(), t -> new ArrayDeque<>());
            if (tokenQueue.size() >= MAX_EVENTS_PER_TOKEN) {
                tokenQueue.pollFirst();
            }
            tokenQueue.addLast(event);
        }
    }

    // ---- DNS ----

    private void dnsLoop() {
        byte[] buf = new byte[512];
        DatagramSocket socket = dnsSocket;
        while (socket != null && !socket.isClosed()) {
            try {
                DatagramPacket packet = new DatagramPacket(buf, buf.length);
                socket.receive(packet);
                handleDns(socket, buf, packet);
            } catch (IOException e) {
                if (socket.isClosed()) {
                    break;
                }
                // geçici bir alım hatası: dinlemeye devam et
            } catch (RuntimeException e) {
                // bozuk/anlaşılamayan paket: yoksay, dinlemeye devam et
            }
        }
    }

    private void handleDns(DatagramSocket socket, byte[] buf, DatagramPacket packet) throws IOException {
        int length = packet.getLength();
        if (length < 12) {
            return; // başlık için bile çok kısa
        }
        int pos = 12;
        StringBuilder name = new StringBuilder();
        while (true) {
            if (pos >= length) {
                return; // sınır dışına taştı, bozuk paket
            }
            int labelLen = buf[pos] & 0xFF;
            if (labelLen == 0) {
                pos++;
                break;
            }
            if ((labelLen & 0xC0) == 0xC0) {
                return; // isim sıkıştırması desteklenmiyor, sorgu paketlerinde beklenmez
            }
            pos++;
            if (pos + labelLen > length) {
                return;
            }
            if (name.length() > 0) {
                name.append('.');
            }
            name.append(new String(buf, pos, labelLen, StandardCharsets.US_ASCII));
            pos += labelLen;
        }
        int questionEnd = pos + 4; // QTYPE(2) + QCLASS(2)
        if (questionEnd > length) {
            return;
        }
        int qtype = ((buf[pos] & 0xFF) << 8) | (buf[pos + 1] & 0xFF);

        String qname = name.toString();
        String token = matchToken(qname);
        boolean isApex = token == null && qname.equalsIgnoreCase(baseDomain);
        if (token == null && !isApex) {
            return;
        }

        if (token != null) {
            String source = packet.getAddress().getHostAddress();
            if (accepted(source)) {
                addEvent(new OobEvent(token, "dns", source,
                        System.currentTimeMillis(), "DNS query (type=" + qtype + "): " + qname));
            }
        }

        // Yalnızca TYPE A (1) ve ANY (255) sorgularına A kaydı dönülür; AAAA (28), NS, SOA vb.
        // sorgulara soru tipiyle çelişen sahte bir A RR'si yerine geçerli NOERROR/NODATA (ANCOUNT=0) dönülür.
        byte[] response = (qtype == 1 || qtype == 255)
                ? buildDnsResponse(buf, questionEnd, dnsAnswerIpBytes)
                : buildEmptyDnsResponse(buf, questionEnd);
        socket.send(new DatagramPacket(response, response.length, packet.getAddress(), packet.getPort()));
    }

    /**
     * The token of a query for {@code <token>.<baseDomain>} (any case), or null when the name is not ours. Labels in
     * front of the token are allowed: {@code $(whoami).<token>.<baseDomain>} is how a blind injection sends data out,
     * and the event's detail keeps the whole name.
     */
    private String matchToken(String qname) {
        String name = qname.toLowerCase(Locale.ROOT);
        String suffix = "." + baseDomain.toLowerCase(Locale.ROOT);
        if (!name.endsWith(suffix)) {
            return null;
        }
        String prefix = name.substring(0, name.length() - suffix.length());
        String token = prefix.substring(prefix.lastIndexOf('.') + 1);
        return token.isEmpty() ? null : token;
    }

    /** Gelen sorguyu yanıtlayan, {@code ip}'ye işaret eden minimal bir A kaydı yanıtı üretir. */
    private static byte[] buildDnsResponse(byte[] request, int questionEnd, byte[] ip) {
        byte[] resp = new byte[questionEnd + 16];
        resp[0] = request[0];
        resp[1] = request[1]; // ID aynen kopyalanır
        resp[2] = (byte) 0x84; // QR=1, Opcode=0000, AA=1, TC=0, RD=0
        resp[3] = 0x00;        // RA=0, Z=000, RCODE=0000
        resp[4] = 0x00;
        resp[5] = 0x01; // QDCOUNT=1
        resp[6] = 0x00;
        resp[7] = 0x01; // ANCOUNT=1
        resp[8] = 0x00;
        resp[9] = 0x00; // NSCOUNT=0
        resp[10] = 0x00;
        resp[11] = 0x00; // ARCOUNT=0
        System.arraycopy(request, 12, resp, 12, questionEnd - 12); // soru bölümü aynen

        int p = questionEnd;
        resp[p++] = (byte) 0xC0;
        resp[p++] = 0x0C; // isim: offset 12'ye işaret eden sıkıştırma göstericisi
        resp[p++] = 0x00;
        resp[p++] = 0x01; // TYPE A
        resp[p++] = 0x00;
        resp[p++] = 0x01; // CLASS IN
        resp[p++] = 0x00;
        resp[p++] = 0x00;
        resp[p++] = 0x00;
        resp[p++] = 0x3C; // TTL 60
        resp[p++] = 0x00;
        resp[p++] = 0x04; // RDLENGTH 4
        resp[p++] = ip[0];
        resp[p++] = ip[1];
        resp[p++] = ip[2];
        resp[p] = ip[3]; // RDATA
        return resp;
    }

    /** A kaydı dışındaki (ör. AAAA) yetkili alan sorguları için geçerli NOERROR/NODATA (ANCOUNT=0) yanıtı. */
    private static byte[] buildEmptyDnsResponse(byte[] request, int questionEnd) {
        byte[] resp = new byte[questionEnd];
        resp[0] = request[0];
        resp[1] = request[1];
        resp[2] = (byte) 0x84; // QR=1, AA=1
        resp[3] = 0x00;        // RCODE=0 (NOERROR)
        resp[4] = 0x00;
        resp[5] = 0x01;        // QDCOUNT=1
        // ANCOUNT, NSCOUNT, ARCOUNT = 0
        System.arraycopy(request, 12, resp, 12, questionEnd - 12);
        return resp;
    }

    /** Verilen dizgenin geçerli bir noktalı-ondalık IPv4 adresi olup olmadığını döner. */
    public static boolean isValidIPv4(String ip) {
        if (ip == null) {
            return false;
        }
        String[] parts = ip.trim().split("\\.", -1);
        if (parts.length != 4) {
            return false;
        }
        try {
            for (int i = 0; i < 4; i++) {
                if (parts[i].isEmpty()) {
                    return false;
                }
                int v = Integer.parseInt(parts[i]);
                if (v < 0 || v > 255) {
                    return false;
                }
            }
            return true;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    /** "a.b.c.d" biçimini 4 baytlık IPv4 adresine çevirir; geçersizse sessizce 127.0.0.1'e düşer. */
    private static byte[] parseIPv4(String ip) {
        if (!isValidIPv4(ip)) {
            return new byte[] {127, 0, 0, 1};
        }
        String[] parts = ip.trim().split("\\.", -1);
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) {
            out[i] = (byte) Integer.parseInt(parts[i]);
        }
        return out;
    }

    // ---- HTTP ----

    private void handleHttp(HttpExchange exchange) throws IOException {
        try {
            String path = exchange.getRequestURI().getPath();
            String token = extractToken(path);
            if (token != null && !token.isEmpty()) {
                String remote = exchange.getRemoteAddress() == null || exchange.getRemoteAddress().getAddress() == null
                        ? "?" : exchange.getRemoteAddress().getAddress().getHostAddress();
                if (accepted("?".equals(remote) ? null : remote)) {
                    String ua = exchange.getRequestHeaders().getFirst("User-Agent");
                    addEvent(new OobEvent(token, "http", remote, System.currentTimeMillis(),
                            "HTTP " + exchange.getRequestMethod() + " " + path
                                    + " (User-Agent: " + (ua == null ? "-" : ua) + ")"));
                }
            }
            byte[] body = "ok".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (var os = exchange.getResponseBody()) {
                os.write(body);
            }
        } catch (RuntimeException e) {
            exchange.sendResponseHeaders(200, -1);
        } finally {
            exchange.close();
        }
    }

    private static String extractToken(String path) {
        int idx = path.indexOf(HTTP_CONTEXT);
        String rest = idx >= 0 ? path.substring(idx + HTTP_CONTEXT.length()) : "";
        int slash = rest.indexOf('/');
        return slash >= 0 ? rest.substring(0, slash) : rest;
    }

    // ---- Uzak API (yalnızca enableRemoteApi çağrıldıysa kayıtlı) ----

    /**
     * {@code /api/health} ve {@code /api/events} (GET/DELETE) — hepsi {@code Authorization:
     * Bearer <apiKey>} ister. Bu context yalnızca {@link #enableRemoteApi} çağrıldıysa kayıtlıdır;
     * yerel/aynı-makine kullanımında hiç devreye girmez.
     */
    private void handleApi(HttpExchange exchange) {
        try {
            if (!authorized(exchange)) {
                exchange.sendResponseHeaders(401, -1);
                return;
            }
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            if ("/api/health".equals(path) && "GET".equals(method)) {
                // With the API on its own HTTPS port, tell the client where callbacks go: targets
                // still call the plain HTTP port, which the client cannot derive from the API URL.
                String health = "ok " + baseDomain;
                HttpServer callbacks = httpServer;
                if (apiServer != null && callbacks != null) {
                    health += "\nhttp-port " + callbacks.getAddress().getPort();
                }
                writeBody(exchange, 200, health.getBytes(StandardCharsets.UTF_8));
            } else if ("/api/events".equals(path) && "GET".equals(method)) {
                String token = queryParam(exchange.getRequestURI().getRawQuery(), "token");
                List<OobEvent> evs = (token == null || token.isEmpty()) ? allEvents() : events(token);
                String body = evs.stream().map(OobEvent::toLine).reduce((a, b) -> a + "\n" + b).orElse("");
                writeBody(exchange, 200, body.getBytes(StandardCharsets.UTF_8));
            } else if ("/api/events".equals(path) && "DELETE".equals(method)) {
                clear();
                exchange.sendResponseHeaders(204, -1);
            } else {
                exchange.sendResponseHeaders(404, -1);
            }
        } catch (RuntimeException e) {
            try {
                exchange.sendResponseHeaders(400, -1);
            } catch (IOException ignored) {
            }
        } catch (IOException e) {
            // İstemci muhtemelen zaten bağlantıyı kesti; sessizce yoksay.
        } finally {
            exchange.close();
        }
    }

    /** Sabit-zamanlı karşılaştırmayla {@code Authorization: Bearer <remoteApiKey>} doğrular. */
    private boolean authorized(HttpExchange exchange) {
        String key = remoteApiKey;
        if (key == null) {
            return false;
        }
        String header = exchange.getRequestHeaders().getFirst("Authorization");
        if (header == null) {
            return false;
        }
        byte[] got = header.getBytes(StandardCharsets.UTF_8);
        byte[] want = ("Bearer " + key).getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(got, want);
    }

    private static void writeBody(HttpExchange exchange, int status, byte[] body) throws IOException {
        // HttpExchange.sendResponseHeaders: 0 "chunked" anlamına gelir, boş-ama-sabit-uzunluklu
        // bir gövde için -1 kullanılmalı.
        exchange.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);
        if (body.length > 0) {
            try (var os = exchange.getResponseBody()) {
                os.write(body);
            }
        }
    }

    private static String queryParam(String rawQuery, String name) {
        if (rawQuery == null) {
            return null;
        }
        for (String part : rawQuery.split("&")) {
            int eq = part.indexOf('=');
            String k = eq >= 0 ? part.substring(0, eq) : part;
            if (!k.equals(name)) {
                continue;
            }
            String v = eq >= 0 ? part.substring(eq + 1) : "";
            return URLDecoder.decode(v, StandardCharsets.UTF_8);
        }
        return null;
    }
}
