package com.harpoon;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

import com.harpoon.core.LogSafe;
import org.junit.jupiter.api.Test;

class LogSafeTest {
    @Test
    void plainTextIsReturnedAsIs() {
        String host = "example.com";
        assertSame(host, LogSafe.of(host));
    }

    @Test
    void lineBreaksCannotStartANewLogEntry() {
        assertEquals("evil.com\\r\\n2026-01-01 INFO fake", LogSafe.of("evil.com\r\n2026-01-01 INFO fake"));
    }

    @Test
    void otherControlCharactersAreEscaped() {
        assertEquals("a\\u001b[31mb\\u2028c", LogSafe.of("a\u001b[31mb c"));
    }

    @Test
    void nullIsWrittenAsNull() {
        assertEquals("null", LogSafe.of(null));
    }
}
