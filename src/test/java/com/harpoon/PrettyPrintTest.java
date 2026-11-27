package com.harpoon;

import com.harpoon.core.PrettyPrint;
import com.harpoon.core.PrettyPrint.Format;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PrettyPrintTest {

    // ---- detect ----

    @Test
    void detectsJsonFromContentType() {
        assertEquals(Format.JSON, PrettyPrint.detect("application/json; charset=utf-8", "whatever"));
    }

    @Test
    void detectsXmlFromContentType() {
        assertEquals(Format.XML, PrettyPrint.detect("text/xml", "whatever"));
    }

    @Test
    void detectsJsonFromBodyShapeWhenContentTypeMissing() {
        assertEquals(Format.JSON, PrettyPrint.detect(null, "  {\"a\":1}"));
        assertEquals(Format.JSON, PrettyPrint.detect("", "[1,2,3]"));
    }

    @Test
    void detectsXmlFromBodyShapeWhenContentTypeMissing() {
        assertEquals(Format.XML, PrettyPrint.detect(null, "<root/>"));
    }

    @Test
    void detectsNoneForPlainTextOrEmpty() {
        assertEquals(Format.NONE, PrettyPrint.detect(null, "just some text"));
        assertEquals(Format.NONE, PrettyPrint.detect(null, "   "));
        assertEquals(Format.NONE, PrettyPrint.detect(null, ""));
    }

    // ---- json() ----

    @Test
    void prettyPrintsSimpleJsonObject() {
        String out = PrettyPrint.json("{\"a\":1,\"b\":\"x\"}");
        assertEquals("{\n  \"a\": 1,\n  \"b\": \"x\"\n}", out);
    }

    @Test
    void prettyPrintsNestedJson() {
        String out = PrettyPrint.json("{\"a\":[1,2,{\"c\":true}],\"b\":null}");
        String expected = "{\n"
                + "  \"a\": [\n"
                + "    1,\n"
                + "    2,\n"
                + "    {\n"
                + "      \"c\": true\n"
                + "    }\n"
                + "  ],\n"
                + "  \"b\": null\n"
                + "}";
        assertEquals(expected, out);
    }

    @Test
    void prettyPrintsEmptyObjectAndArray() {
        assertEquals("{}", PrettyPrint.json("{}"));
        assertEquals("[]", PrettyPrint.json("[]"));
    }

    @Test
    void jsonFallsBackToOriginalOnMalformedInput() {
        String malformed = "{\"a\": 1, \"b\": }";
        assertEquals(malformed, PrettyPrint.json(malformed));
    }

    @Test
    void jsonFallsBackOnTrailingGarbage() {
        String trailing = "{\"a\":1} garbage";
        assertEquals(trailing, PrettyPrint.json(trailing));
    }

    @Test
    void jsonFallsBackOnTruncatedInput() {
        String truncated = "{\"a\": [1, 2,";
        assertEquals(truncated, PrettyPrint.json(truncated));
    }

    @Test
    void jsonHandlesEscapedQuotesInStrings() {
        String out = PrettyPrint.json("{\"a\":\"he said \\\"hi\\\"\"}");
        assertEquals("{\n  \"a\": \"he said \\\"hi\\\"\"\n}", out);
    }

    @Test
    void jsonHandlesEmptyAndNullInput() {
        assertEquals("", PrettyPrint.json(""));
        assertNull(PrettyPrint.json(null));
    }

    // ---- xml() ----

    @Test
    void prettyPrintsSimpleXml() {
        String out = PrettyPrint.xml("<root><a>1</a><b>2</b></root>");
        assertTrue(out.contains("<root>"));
        assertTrue(out.contains("<a>1</a>"));
        assertTrue(out.contains("<b>2</b>"));
        assertTrue(out.indexOf('\n') >= 0, "expected line breaks in pretty output");
    }

    @Test
    void xmlFallsBackToOriginalOnMalformedInput() {
        String malformed = "<root><a>1</a";
        assertEquals(malformed, PrettyPrint.xml(malformed));
    }

    @Test
    void xmlFallsBackOnUnclosedTag() {
        String malformed = "<root><a></root>";
        assertEquals(malformed, PrettyPrint.xml(malformed));
    }

    @Test
    void xmlRejectsDoctypeAndFallsBackSafely() {
        // XXE/entity-bomb koruması: DOCTYPE bildirimi varsa ayrıştırma reddedilir, orijinal metin
        // değişmeden döner ve hiçbir varlık genişletilmez/çözümlenmez (istisna fırlatılmaz).
        String withDoctype = "<!DOCTYPE foo [<!ENTITY xxe \"pwned\">]><root>&xxe;</root>";
        assertEquals(withDoctype, PrettyPrint.xml(withDoctype));
    }

    @Test
    void xmlHandlesEmptyAndNullInput() {
        assertEquals("", PrettyPrint.xml(""));
        assertNull(PrettyPrint.xml(null));
    }

    // ---- pretty() (otomatik algılama) ----

    @Test
    void prettyAutoDetectsAndFormatsJsonBody() {
        String out = PrettyPrint.pretty("application/json", "{\"x\":1}");
        assertEquals("{\n  \"x\": 1\n}", out);
    }

    @Test
    void prettyAutoDetectsAndFormatsXmlBody() {
        String out = PrettyPrint.pretty(null, "<a><b>1</b></a>");
        assertTrue(out.contains("<b>1</b>"));
    }

    @Test
    void prettyLeavesPlainTextUnchanged() {
        assertEquals("just plain text", PrettyPrint.pretty("text/plain", "just plain text"));
    }

    @Test
    void prettyHandlesEmptyBody() {
        assertEquals("", PrettyPrint.pretty("application/json", ""));
    }

    // ---- looksLikeHtml() ----

    @Test
    void looksLikeHtmlDetectsFullHtmlDocument() {
        assertTrue(PrettyPrint.looksLikeHtml(null, "<!DOCTYPE html><html><body>hi</body></html>"));
        assertTrue(PrettyPrint.looksLikeHtml(null, "  <html><head></head><body></body></html>"));
    }

    @Test
    void looksLikeHtmlDetectsFromContentTypeAloneEvenWithoutLeadingAngleBracket() {
        // Content-Type ipucu tek başına yeterli olmalı; gövde '<' ile başlamasa bile.
        assertTrue(PrettyPrint.looksLikeHtml("text/html; charset=utf-8", "just some text, no tags"));
        assertTrue(PrettyPrint.looksLikeHtml("text/html", ""));
    }

    @Test
    void looksLikeHtmlRejectsJson() {
        assertFalse(PrettyPrint.looksLikeHtml("application/json", "{\"a\":1}"));
        assertFalse(PrettyPrint.looksLikeHtml(null, "{\"a\":1}"));
    }

    @Test
    void looksLikeHtmlRejectsNonHtmlXml() {
        assertFalse(PrettyPrint.looksLikeHtml("application/xml", "<root/>"));
        assertFalse(PrettyPrint.looksLikeHtml(null, "<root><a>1</a></root>"));
    }

    @Test
    void looksLikeHtmlRejectsEmptyOrNullBody() {
        assertFalse(PrettyPrint.looksLikeHtml(null, ""));
        assertFalse(PrettyPrint.looksLikeHtml(null, "   "));
        assertFalse(PrettyPrint.looksLikeHtml(null, null));
    }

    @Test
    void deeplyNestedJsonFallsBackWithoutStackOverflowError() {
        String deep = "[".repeat(6000) + "]".repeat(6000);
        assertEquals(deep, PrettyPrint.json(deep));
        String hugeDeep = "[".repeat(20_000) + "]".repeat(20_000);
        assertEquals(hugeDeep, PrettyPrint.json(hugeDeep));
    }

    @Test
    void handlesUtf8BomAndRejectsNonAsciiDigitsInJson() {
        assertEquals("{\n  \"a\": 1\n}", PrettyPrint.pretty(null, "\uFEFF{\"a\":1}"));
        String nonAsciiDigit = "[٣]";
        assertEquals(nonAsciiDigit, PrettyPrint.json(nonAsciiDigit));
    }

    @Test
    void xmlPreservesNonUtf8DeclaredEncodingCharsAndWhitespaceLeafNodes() {
        String latinXml = "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><root><name>café</name><space>   </space></root>";
        String out = PrettyPrint.xml(latinXml);
        assertTrue(out.contains("<name>café</name>"), "should not produce mojibake: " + out);
        assertTrue(out.contains("<space>   </space>"), "should preserve whitespace-only leaf text: " + out);
    }
}
