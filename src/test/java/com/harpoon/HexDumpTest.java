package com.harpoon;

import com.harpoon.core.HexDump;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HexDumpTest {

    @Test
    void emptyOrNullInputProducesEmptyString() {
        assertEquals("", HexDump.hex(new byte[0]));
        assertEquals("", HexDump.hex(null));
    }

    @Test
    void shortAsciiLineFormatsOffsetHexAndAscii() {
        String out = HexDump.hex("Hello".getBytes(StandardCharsets.US_ASCII));
        assertTrue(out.startsWith("00000000  "), "should start with 8-digit offset: " + out);
        assertTrue(out.contains("48 65 6c 6c 6f"), "should contain hex bytes for 'Hello': " + out);
        assertTrue(out.endsWith("|Hello|"), "should end with ascii column: " + out);
        assertEquals(1, out.lines().count());
    }

    @Test
    void nonPrintableBytesShownAsDot() {
        byte[] data = {0x00, 0x01, (byte) 0x7f, (byte) 0xff, 'A'};
        String out = HexDump.hex(data);
        assertTrue(out.contains("00 01 7f ff 41"), "hex bytes mismatch: " + out);
        assertTrue(out.endsWith("|....A|"), "non-printables should render as dots: " + out);
    }

    @Test
    void exactlySixteenBytesIsOneLineWithNoPadding() {
        byte[] data = new byte[16];
        for (int i = 0; i < 16; i++) {
            data[i] = (byte) i;
        }
        String out = HexDump.hex(data);
        assertEquals(1, out.lines().count());
        assertTrue(out.contains("00 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f"), out);
    }

    @Test
    void multiLineOutputIncrementsOffsetInHex() {
        byte[] data = new byte[20];
        String out = HexDump.hex(data);
        String[] lines = out.split("\n");
        assertEquals(2, lines.length);
        assertTrue(lines[0].startsWith("00000000  "), lines[0]);
        assertTrue(lines[1].startsWith("00000010  "), lines[1]);
    }

    @Test
    void lastPartialLineIsPaddedButAsciiOnlyShowsActualBytes() {
        byte[] data = new byte[18]; // 16 + 2 kalan bayt
        for (int i = 0; i < data.length; i++) {
            data[i] = 'X';
        }
        String out = HexDump.hex(data);
        String[] lines = out.split("\n");
        assertEquals(2, lines.length);
        assertTrue(lines[1].endsWith("|XX|"), lines[1]);
    }
}
