package com.harpoon.core;

import java.security.SecureRandom;

/** {@link OobServer} ve {@link RemoteOobClient} arasında paylaşılan rastgele OOB token üretimi. */
final class OobTokens {

    private static final String CHARS = "abcdefghijklmnopqrstuvwxyz0123456789";
    private static final int LENGTH = 16;
    /** Tokens are the only link between an interaction and a probe, so they must not be guessable. */
    private static final SecureRandom RANDOM = new SecureRandom();

    private OobTokens() {
    }

    /** 16 karakterlik (~82 bit), kriptografik rastgele küçük harf+rakam token üretir (çakışma ihtimali göz ardı edilebilir düzeyde düşük). */
    static String generate() {
        SecureRandom rnd = RANDOM;
        StringBuilder sb = new StringBuilder(LENGTH);
        for (int i = 0; i < LENGTH; i++) {
            sb.append(CHARS.charAt(rnd.nextInt(CHARS.length())));
        }
        return sb.toString();
    }
}
