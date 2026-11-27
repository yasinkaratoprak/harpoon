package com.harpoon.archive;

import javax.crypto.*;
import javax.crypto.spec.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.io.*;

/** v1 envelope: magic(8), salt(16), IV(12), AES-256-GCM ciphertext + 128-bit tag; header is AAD. */
public final class ArchiveCrypto {
    static final byte[] MAGIC = "HPENC001".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    static final int ITERATIONS = 600_000;
    static final long MAX_ENCRYPTED = 64L * 1024 * 1024;
    private ArchiveCrypto() { }
    static boolean encrypted(Path path) throws IOException {
        try (var in = Files.newInputStream(path)) { return Arrays.equals(MAGIC, in.readNBytes(MAGIC.length)); }
    }
    private static Cipher cipher(int mode, char[] password, byte[] header) throws GeneralSecurityException {
        if (password == null || password.length == 0) throw new GeneralSecurityException("Password required");
        byte[] salt = Arrays.copyOfRange(header, 8, 24), iv = Arrays.copyOfRange(header, 24, 36);
        PBEKeySpec spec = new PBEKeySpec(password, salt, ITERATIONS, 256);
        byte[] key = null;
        try {
            key = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv)); cipher.updateAAD(header); return cipher;
        } finally { spec.clearPassword(); if (key != null) Arrays.fill(key, (byte) 0); }
    }
    /** The same envelope for a small in-memory secret (browser state snapshots). */
    public static byte[] seal(byte[] plaintext, char[] password) throws IOException {
        if (plaintext.length + 52L > MAX_ENCRYPTED) throw new IOException("Encrypted data is limited to 64 MiB");
        byte[] header = new byte[36]; new SecureRandom().nextBytes(header); System.arraycopy(MAGIC, 0, header, 0, 8);
        try {
            byte[] body = cipher(Cipher.ENCRYPT_MODE, password, header).doFinal(plaintext);
            byte[] out = Arrays.copyOf(header, 36 + body.length);
            System.arraycopy(body, 0, out, 36, body.length);
            return out;
        } catch (GeneralSecurityException ex) { throw new IOException("Unable to encrypt", ex); }
    }
    public static byte[] open(byte[] sealed, char[] password) throws IOException {
        try {
            if (sealed.length < 52 || !Arrays.equals(MAGIC, Arrays.copyOf(sealed, 8))) throw new GeneralSecurityException();
            return cipher(Cipher.DECRYPT_MODE, password, Arrays.copyOf(sealed, 36)).doFinal(sealed, 36, sealed.length - 36);
        } catch (GeneralSecurityException ex) { throw new IOException("Wrong password or damaged encrypted file"); }
    }
    static void encrypt(Path zip, Path output, char[] password) throws IOException {
        if (Files.size(zip) + 52 > MAX_ENCRYPTED) throw new IOException("Encrypted archives are limited to 64 MiB");
        byte[] header = new byte[36]; new SecureRandom().nextBytes(header); System.arraycopy(MAGIC, 0, header, 0, 8);
        try (var out = Files.newOutputStream(output)) {
            out.write(header);
            try (var encrypted = new CipherOutputStream(out, cipher(Cipher.ENCRYPT_MODE, password, header))) { Files.copy(zip, encrypted); }
        } catch (GeneralSecurityException ex) { throw new IOException("Unable to encrypt archive", ex); }
    }
    static void decrypt(Path input, Path zip, char[] password) throws IOException {
        if (Files.size(input) > MAX_ENCRYPTED) throw new IOException("Encrypted archives are limited to 64 MiB");
        byte[] all = Files.readAllBytes(input);
        try {
            if (all.length < 52) throw new GeneralSecurityException();
            byte[] header = Arrays.copyOf(all, 36);
            byte[] plaintext = cipher(Cipher.DECRYPT_MODE, password, header).doFinal(all, 36, all.length - 36);
            try { Files.write(zip, plaintext); } finally { Arrays.fill(plaintext, (byte) 0); }
        } catch (GeneralSecurityException ex) { throw new IOException("Wrong password or damaged encrypted archive"); }
        finally { Arrays.fill(all, (byte) 0); }
    }
}
