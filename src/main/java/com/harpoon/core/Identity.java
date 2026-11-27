package com.harpoon.core;

/**
 * Yetki matrisi (IDOR/BOLA) testinde denenecek bir "kimlik": bir isim ve bu kimlikle isteğe
 * eklenecek/değiştirilecek ham header satırları.
 *
 * <p>{@code headerBlock} çok satırlı bir metindir; her satır "Ad: Değer" biçiminde olmalıdır,
 * ör. {@code "Cookie: session=xyz\nAuthorization: Bearer abc123"}. Boş bırakılırsa taban istek
 * hiç değiştirilmeden, olduğu gibi bu kimlik için de gönderilir.
 */
public record Identity(String name, String headerBlock) {
}
