package com.harpoon.ui;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The Render view's HTML clean-up (security review SR-03); pure string work, no JavaFX toolkit needed. */
class BodyPaneSanitizerTest {

    private static final String CSP = "<meta http-equiv=\"Content-Security-Policy\"";

    @Test
    void thePolicyIsTheFirstThingInTheDocumentEvenWhenAHeadTagSitsInAComment() {
        String hostile = "<!-- <head> --><html><head><title>x</title></head><body>hi</body></html>";
        String out = BodyPane.sanitizeHtmlForRender(hostile);
        assertTrue(out.startsWith(CSP), "the CSP must come before any target-controlled byte: " + out);
        assertFalse(out.contains("<!-- <head>" + CSP), "the policy must not be written into the comment");
        assertTrue(BodyPane.sanitizeHtmlForRender("<p>no head at all</p>").startsWith(CSP));
        assertTrue(BodyPane.sanitizeHtmlForRender("").startsWith(CSP));
    }

    @Test
    void externalSvgReferencesAreBlankedButLinksKeepTheirTarget() {
        String out = BodyPane.sanitizeHtmlForRender("<svg><image href=\"http://tracker.invalid/a.png\"/>"
                + "<use xlink:href='https://tracker.invalid/s.svg#x'/></svg>"
                + "<a href=\"https://example.invalid/page\">link</a>");
        assertFalse(out.contains("tracker.invalid"), out);
        assertTrue(out.contains("<a href=\"https://example.invalid/page\">"), "navigation links are left alone: " + out);
    }

    @Test
    void aSchemeHiddenBehindCharacterReferencesIsBlanked() {
        String out = BodyPane.sanitizeHtmlForRender("<img src=\"&#104;ttp://tracker.invalid/p.gif\">"
                + "<svg><image href=\"http&colon;//tracker.invalid/q.png\"/></svg>");
        assertFalse(out.contains("tracker.invalid"), out);
    }

    @Test
    void inlineAndDataContentStillRenders() {
        String out = BodyPane.sanitizeHtmlForRender("<img src=\"data:image/png;base64,AAAA\"><p style=\"color:red\">t</p>"
                + "<svg><use href=\"#local\"/></svg>");
        assertTrue(out.contains("data:image/png;base64,AAAA"));
        assertTrue(out.contains("href=\"#local\""));
        assertTrue(out.contains("color:red"));
    }
}
