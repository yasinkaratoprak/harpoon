package com.harpoon.ui;

import com.harpoon.core.Entry;
import com.harpoon.core.RawHttp;
import javafx.scene.Node;
import javafx.scene.control.ContextMenu;
import javafx.scene.control.Menu;
import javafx.scene.control.MenuItem;
import javafx.scene.control.SeparatorMenuItem;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Builds the standard "send this request somewhere" context menu for any table or tree that can name a
 * selected {@link Entry}, so a tab no longer hand-writes one MenuItem per destination.
 *
 * <p><b>How to add a Send-to destination</b>: add a constant to {@link Destination} (label, and a converter
 * to text if the receiver wants text instead of an Entry), pass the matching handler into the tab's
 * constructor as MainApp does for the others, and call {@code .entry(Destination.X, handler)} (or
 * {@code .text(...)}) in the builder chain of every tab that should offer it. Order in the menu is the
 * order of the builder calls, so each tab keeps its own layout; labels live here and can be overridden per
 * call. The item does nothing when the selection is empty.
 */
final class SendToMenu {

    /** A place a selected entry can be sent to. {@code asText} is {@code null} for Entry receivers. */
    enum Destination {
        REQUESTER("Send to Requester (Ctrl/Cmd+R)", null),
        FUZZER("Send to Fuzzer (Ctrl/Cmd+I)", null),
        INSPECTOR("Send to Inspector", null),
        NOTEBOOK("Save to Notebook", null),
        ACCESS_CONTROL("Send to Access Control", null),
        GRAPHQL("Open in GraphQL workbench", null),
        ACTIVE_SCAN("Active scan", null),
        ADD_TO_SCOPE("Add to scope (host)", null),
        DECODER("Send to Decoder", e -> RawHttp.toView(e.request(), false).text()),
        DIFF_A("Send to Diff (A)", SendToMenu::responseOrRequestText),
        DIFF_B("Send to Diff (B)", SendToMenu::responseOrRequestText);

        final String label;
        final Function<Entry, String> asText;

        Destination(String label, Function<Entry, String> asText) {
            this.label = label;
            this.asText = asText;
        }
    }

    private SendToMenu() {
    }

    /** What Diff gets: the response when there is one, otherwise the request. */
    private static String responseOrRequestText(Entry e) {
        return RawHttp.toView(e.response() != null ? e.response() : e.request(), true).text();
    }

    /** Menu for the entry that {@code selection} returns at click time ({@code null} = nothing selected). */
    static Builder forEntry(Node anchor, Supplier<Entry> selection) {
        return new Builder(anchor, selection);
    }

    /**
     * Menu for a raw request (for example the text of an editor): the entry is built on demand from the
     * wire bytes and the target. The bytes are used as given, nothing is re-framed or re-parsed.
     */
    static Builder forRequest(Node anchor, Supplier<byte[]> wire, String host, int port, boolean tls) {
        return new Builder(anchor, () -> {
            byte[] bytes = wire.get();
            return bytes == null ? null : entryFromRequest(bytes, host, port, tls);
        });
    }

    /** Wraps raw request bytes into an Entry; only the request line is read (method and path). */
    static Entry entryFromRequest(byte[] wire, String host, int port, boolean tls) {
        String head = new String(wire, StandardCharsets.ISO_8859_1);
        int eol = head.indexOf('\n');
        String[] line = (eol < 0 ? head : head.substring(0, eol)).trim().split(" +");
        String method = line.length > 0 && !line[0].isEmpty() ? line[0] : "GET";
        String path = line.length > 1 ? line[1] : "/";
        return new Entry(0, System.currentTimeMillis(), tls, host, port, method, path, 0, wire, null, 0);
    }

    static final class Builder {
        private final Node anchor;
        private final Supplier<Entry> selection;
        private final List<MenuItem> items = new ArrayList<>();
        private boolean disableWithoutSelection;

        private Builder(Node anchor, Supplier<Entry> selection) {
            this.anchor = anchor;
            this.selection = selection;
        }

        /** Sends the selected Entry to an Entry receiver, using the destination's standard label. */
        Builder entry(Destination d, Consumer<Entry> handler) {
            return entry(d, d.label, handler);
        }

        Builder entry(Destination d, String label, Consumer<Entry> handler) {
            if (d.asText != null) {
                throw new IllegalArgumentException(d + " receives text, use text()");
            }
            return item(label, handler);
        }

        /** Sends the selected entry, converted to text, to a text receiver (Decoder, Diff). */
        Builder text(Destination d, Consumer<String> handler) {
            if (d.asText == null) {
                throw new IllegalArgumentException(d + " receives an Entry, use entry()");
            }
            return item(d.label, e -> handler.accept(d.asText.apply(e)));
        }

        Builder copyUrl() {
            return item("Copy URL", e -> Ui.copyToClipboard(Ui.entryUrl(e)));
        }

        Builder copyAs() {
            Menu copyAs = new Menu("Copy as");
            copyAs.getItems().addAll(Ui.copyAsItems(anchor, selection));
            items.add(copyAs);
            return this;
        }

        Builder separator() {
            items.add(new SeparatorMenuItem());
            return this;
        }

        /** A tab-specific item (for example Logger's Highlight) placed at this position. */
        Builder custom(MenuItem item) {
            items.add(item);
            return this;
        }

        /** Greys out every item while the selection is empty (for example a Site Map folder node). */
        Builder disableWithoutSelection() {
            disableWithoutSelection = true;
            return this;
        }

        ContextMenu build() {
            ContextMenu menu = new ContextMenu(items.toArray(new MenuItem[0]));
            if (disableWithoutSelection) {
                menu.setOnShowing(a -> {
                    boolean disable = selection.get() == null;
                    for (MenuItem item : menu.getItems()) {
                        if (!(item instanceof SeparatorMenuItem)) {
                            item.setDisable(disable);
                        }
                    }
                });
            }
            return menu;
        }

        private Builder item(String label, Consumer<Entry> handler) {
            MenuItem item = new MenuItem(label);
            item.setOnAction(a -> {
                Entry e = selection.get();
                if (e != null) {
                    // The views keep previews only: the receiver always gets the complete exchange.
                    FullEntries.withFull(e, handler);
                }
            });
            items.add(item);
            return this;
        }
    }
}
