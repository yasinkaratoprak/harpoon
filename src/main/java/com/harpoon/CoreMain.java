package com.harpoon;

import com.harpoon.core.Engine;

/** Arayüzsüz çalıştırma (hata ayıklama ve duman testi için): CoreMain [port] */
public final class CoreMain {
    public static void main(String[] args) throws Exception {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 8080;
        Engine engine = new Engine(Engine.defaultDataDir(), Engine.defaultDataDir(),
                e -> System.out.printf("#%d %s %s -> %d (%d ms)%n", e.id(), e.method(), e.url(), e.status(), e.durationMillis()));
        engine.ca.exportPem(Engine.defaultDataDir().resolve("harpoon-ca.crt"));
        engine.startProxy("127.0.0.1", port);
        System.out.println("Harpoon proxy 127.0.0.1:" + port + " dinliyor");
        Thread.currentThread().join();
    }
}
