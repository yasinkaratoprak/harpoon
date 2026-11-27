package com.harpoon.core;

import org.w3c.dom.Document;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerException;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.util.Locale;

/**
 * JSON ve XML gövdelerini okunaklı biçimde (girinti + satır sonu) yeniden yazdırır. Tam
 * spesifikasyon doğrulaması yapmaz; ayrıştırma güvenle tamamlanamazsa (bozuk/eksik girdi,
 * tanınamayan format) orijinal metni OLDUĞU GİBİ döner — asla istisna fırlatmaz.
 *
 * <p>XML ayrıştırması, Harpoon'un doğası gereği güvenilmeyen (saldırgan kontrollü) yanıt
 * gövdelerini işlediği için DOCTYPE bildirimlerini tamamen reddeder (XXE/harici varlık
 * genişletmesine karşı); böyle bir gövde için de güvenli biçimde orijinal metne döner.</p>
 */
public final class PrettyPrint {

    /** Algılanan gövde biçimi. */
    public enum Format { JSON, XML, NONE }

    private static final String INDENT_UNIT = "  ";
    /** Çok derin iç içe JSON'da (ör. 6000+ katmanlı '[' dizisi) hem StackOverflowError'ı hem de
     *  O(derinlik²) girinti kaynaklı OutOfMemoryError'ı önleyen üst sınırlar. */
    private static final int MAX_JSON_DEPTH = 256;
    private static final int MIN_JSON_OUTPUT_CAP = 4 * 1024 * 1024;
    private static final int MAX_JSON_OUTPUT_CAP = 32 * 1024 * 1024;

    private PrettyPrint() {
    }

    private static String stripBom(String s) {
        return (s != null && !s.isEmpty() && s.charAt(0) == '\uFEFF') ? s.substring(1) : s;
    }

    /**
     * Önce Content-Type başlığına, o belirsizse gövdenin ilk anlamlı karakterine bakarak
     * biçimi tahmin eder ({@code {}/[} -> JSON, {@code <} -> XML).
     */
    public static Format detect(String contentType, String body) {
        String ct = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        if (ct.contains("json")) {
            return Format.JSON;
        }
        if (ct.contains("xml")) {
            return Format.XML;
        }
        if (body == null) {
            return Format.NONE;
        }
        String s = stripBom(body).strip();
        if (s.isEmpty()) {
            return Format.NONE;
        }
        char c = s.charAt(0);
        if (c == '{' || c == '[') {
            return Format.JSON;
        }
        if (c == '<') {
            return Format.XML;
        }
        return Format.NONE;
    }

    /**
     * Gövdenin HTML olarak RENDER edilebilir görünüp görünmediğini tahmin eder (ör. "Render"
     * sekmesinin gösterilip gösterilmeyeceğine karar vermek için). {@link #detect} JSON/XML/NONE
     * ayrımı yapar ve {@code <} ile başlayan her şeyi XML sayar; HTML ayrı bir sınıflandırma
     * gerektirir çünkü hem Content-Type ("text/html") hem de gövde şekli ("<html", "<!doctype")
     * JSON/XML'den bağımsız olarak kontrol edilmeli.
     */
    public static boolean looksLikeHtml(String contentType, String body) {
        String ct = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        if (ct.contains("html")) {
            return true;
        }
        if (ct.contains("json") || ct.contains("xml")) {
            return false; // Content-Type başka bir biçimi açıkça belirtiyor
        }
        if (body == null) {
            return false;
        }
        String s = stripBom(body).strip();
        if (s.isEmpty()) {
            return false;
        }
        String lower = s.toLowerCase(Locale.ROOT);
        return lower.startsWith("<!doctype html") || lower.startsWith("<html");
    }

    /** Algılanan biçime göre güzelleştirir; biçim tanınamazsa ya da ayrıştırma başarısız olursa gövdeyi değiştirmeden döner. */
    public static String pretty(String contentType, String body) {
        if (body == null || body.isEmpty()) {
            return body;
        }
        return switch (detect(contentType, body)) {
            case JSON -> json(body);
            case XML -> xml(body);
            case NONE -> body;
        };
    }

    // ---- JSON ----

    /** Verilen metni JSON olarak ayrıştırıp girintili biçimde yazar; başarısız olursa metni olduğu gibi döner. */
    public static String json(String text) {
        if (text == null || text.isBlank()) {
            return text;
        }
        String clean = stripBom(text);
        if (clean.isBlank()) {
            return text;
        }
        try {
            int outputCap = (int) Math.max(MIN_JSON_OUTPUT_CAP,
                    Math.min((long) MAX_JSON_OUTPUT_CAP, (long) clean.length() * 4L));
            JsonParser p = new JsonParser(clean, outputCap);
            StringBuilder out = new StringBuilder(Math.min(clean.length() + 64, 65536));
            p.skipWs();
            p.writeValue(out, 0);
            p.skipWs();
            if (!p.atEnd()) {
                return text; // fazladan içerik var, güvenle ayrıştırılamadı
            }
            return out.toString();
        } catch (RuntimeException | StackOverflowError e) {
            return text;
        }
    }

    /** Basit, bağımlılıksız bir "ayrıştırırken yazan" JSON ayrıştırıcı. Bir ağaç kurmaz; tek geçişte girintili çıktı üretir. */
    private static final class JsonParser {
        private final String s;
        private final int maxOutputChars;
        private int i;

        JsonParser(String s, int maxOutputChars) {
            this.s = s;
            this.maxOutputChars = maxOutputChars;
        }

        private static boolean isAsciiDigit(char c) {
            return c >= '0' && c <= '9';
        }

        boolean atEnd() {
            return i >= s.length();
        }

        void skipWs() {
            while (i < s.length() && Character.isWhitespace(s.charAt(i))) {
                i++;
            }
        }

        char peek() {
            if (atEnd()) {
                throw new IllegalStateException("unexpected end of input");
            }
            return s.charAt(i);
        }

        void writeValue(StringBuilder out, int depth) {
            if (depth > MAX_JSON_DEPTH) {
                throw new IllegalStateException("maximum JSON nesting depth exceeded");
            }
            skipWs();
            char c = peek();
            if (c == '{') {
                writeObject(out, depth);
            } else if (c == '[') {
                writeArray(out, depth);
            } else if (c == '"') {
                out.append(readStringRaw());
            } else if (c == '-' || isAsciiDigit(c)) {
                out.append(readNumberRaw());
            } else if (s.startsWith("true", i)) {
                out.append("true");
                i += 4;
            } else if (s.startsWith("false", i)) {
                out.append("false");
                i += 5;
            } else if (s.startsWith("null", i)) {
                out.append("null");
                i += 4;
            } else {
                throw new IllegalStateException("unexpected character: " + c);
            }
        }

        void writeObject(StringBuilder out, int depth) {
            expect('{');
            skipWs();
            if (!atEnd() && peek() == '}') {
                i++;
                out.append("{}");
                return;
            }
            out.append("{\n");
            boolean first = true;
            while (true) {
                if (!first) {
                    out.append(",\n");
                }
                indent(out, depth + 1);
                skipWs();
                if (atEnd() || peek() != '"') {
                    throw new IllegalStateException("expected an object key");
                }
                out.append(readStringRaw());
                skipWs();
                expect(':');
                out.append(": ");
                writeValue(out, depth + 1);
                skipWs();
                first = false;
                if (atEnd()) {
                    throw new IllegalStateException("unterminated object");
                }
                char c = peek();
                if (c == ',') {
                    i++;
                    skipWs();
                } else if (c == '}') {
                    i++;
                    break;
                } else {
                    throw new IllegalStateException("expected ',' or '}'");
                }
            }
            out.append('\n');
            indent(out, depth);
            out.append('}');
        }

        void writeArray(StringBuilder out, int depth) {
            expect('[');
            skipWs();
            if (!atEnd() && peek() == ']') {
                i++;
                out.append("[]");
                return;
            }
            out.append("[\n");
            boolean first = true;
            while (true) {
                if (!first) {
                    out.append(",\n");
                }
                indent(out, depth + 1);
                writeValue(out, depth + 1);
                skipWs();
                first = false;
                if (atEnd()) {
                    throw new IllegalStateException("unterminated array");
                }
                char c = peek();
                if (c == ',') {
                    i++;
                    skipWs();
                } else if (c == ']') {
                    i++;
                    break;
                } else {
                    throw new IllegalStateException("expected ',' or ']'");
                }
            }
            out.append('\n');
            indent(out, depth);
            out.append(']');
        }

        void expect(char c) {
            skipWs();
            if (atEnd() || peek() != c) {
                throw new IllegalStateException("expected '" + c + "'");
            }
            i++;
        }

        /** Açılış/kapanış tırnaklarıyla birlikte ham dize dilimini döner (kaçışları yorumlamaz, sadece atlar). */
        String readStringRaw() {
            int start = i;
            expectNoSkip('"');
            i++;
            while (true) {
                if (atEnd()) {
                    throw new IllegalStateException("unterminated string");
                }
                char c = s.charAt(i++);
                if (c == '\\') {
                    if (atEnd()) {
                        throw new IllegalStateException("invalid escape sequence");
                    }
                    i++; // kaçışla gelen karakteri atla (dört onaltılık haneli kaçışların kalan haneleri normal akışta geçer)
                } else if (c == '"') {
                    break;
                }
            }
            return s.substring(start, i);
        }

        String readNumberRaw() {
            int start = i;
            if (peek() == '-') {
                i++;
            }
            requireDigit();
            while (!atEnd() && isAsciiDigit(peek())) {
                i++;
            }
            if (!atEnd() && peek() == '.') {
                i++;
                requireDigit();
                while (!atEnd() && isAsciiDigit(peek())) {
                    i++;
                }
            }
            if (!atEnd() && (peek() == 'e' || peek() == 'E')) {
                i++;
                if (!atEnd() && (peek() == '+' || peek() == '-')) {
                    i++;
                }
                requireDigit();
                while (!atEnd() && isAsciiDigit(peek())) {
                    i++;
                }
            }
            return s.substring(start, i);
        }

        void requireDigit() {
            if (atEnd() || !isAsciiDigit(peek())) {
                throw new IllegalStateException("invalid number");
            }
        }

        void expectNoSkip(char c) {
            if (atEnd() || peek() != c) {
                throw new IllegalStateException("expected '" + c + "'");
            }
        }

        void indent(StringBuilder out, int depth) {
            int add = depth * INDENT_UNIT.length();
            if (out.length() + add > maxOutputChars) {
                throw new IllegalStateException("maximum JSON output size exceeded");
            }
            out.append(INDENT_UNIT.repeat(depth));
        }
    }

    // ---- XML ----

    /** Verilen metni XML olarak ayrıştırıp girintili biçimde yazar; başarısız olursa (XXE korumaları dahil) metni olduğu gibi döner. */
    public static String xml(String text) {
        if (text == null || text.isBlank()) {
            return text;
        }
        String clean = stripBom(text);
        if (clean.isBlank()) {
            return text;
        }
        try {
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            // DOCTYPE'ı tamamen reddet: hem XXE (harici/parametre varlıkları) hem de "billion
            // laughs" türü iç varlık bombalarını, güvenilmeyen bir yanıt gövdesini sırf
            // güzelleştirirken işlemeden önler.
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            dbf.setXIncludeAware(false);
            dbf.setExpandEntityReferences(false);
            DocumentBuilder db = dbf.newDocumentBuilder();
            // Metin zaten çözülmüş bir Java String olduğundan StringReader kullan: böylece XML
            // başlığındaki encoding="ISO-8859-1" bildirimi UTF-8 baytları üzerinde mojibake üretmez.
            Document doc = db.parse(new InputSource(new StringReader(clean)));
            doc.normalize();
            if (doc.getDocumentElement() == null) {
                return text;
            }
            stripBlankTextNodes(doc.getDocumentElement());

            Transformer t = TransformerFactory.newInstance().newTransformer();
            t.setOutputProperty(OutputKeys.INDENT, "yes");
            t.setOutputProperty(OutputKeys.METHOD, "xml");
            t.setOutputProperty("{http://xml.apache.org/xslt}indent-amount", "2");
            StringWriter sw = new StringWriter();
            t.transform(new DOMSource(doc), new StreamResult(sw));
            String result = sw.toString().strip();
            return result.isEmpty() ? text : result + "\n";
        } catch (ParserConfigurationException | SAXException | IOException | TransformerException | RuntimeException e) {
            return text;
        }
    }

    /** Transformer'ın girintilemesi düzgün görünsün diye alt elemanları olan düğümler arasındaki
     *  yalnız-boşluk metin düğümlerini kaldırır; yaprak elemanların (`<leaf>   </leaf>`) boşluk
     *  içeriğini ise korur. */
    private static void stripBlankTextNodes(Node node) {
        NodeList children = node.getChildNodes();
        boolean hasElementChild = false;
        for (int i = 0; i < children.getLength(); i++) {
            if (children.item(i).getNodeType() == Node.ELEMENT_NODE) {
                hasElementChild = true;
                break;
            }
        }
        if (!hasElementChild) {
            return;
        }
        for (int i = children.getLength() - 1; i >= 0; i--) {
            Node child = children.item(i);
            if (child.getNodeType() == Node.TEXT_NODE && child.getTextContent().isBlank()) {
                node.removeChild(child);
            } else if (child.getNodeType() == Node.ELEMENT_NODE) {
                stripBlankTextNodes(child);
            }
        }
    }
}
