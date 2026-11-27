package com.harpoon.ui;

import com.harpoon.core.CapturePolicy;
import com.harpoon.core.Scope;
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Label;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Region;
import javafx.util.Duration;

/**
 * Ana pencerenin altında her zaman görünen kayıt modu göstergesi: bir tester kaydı daralttığını unutmasın.
 * Kısıtlı modda renk uyarı rengidir; kapsam boşsa hiçbir şeyin kaydedilmediği ayrıca söylenir.
 */
final class CaptureIndicator extends HBox {

    private final CapturePolicy policy;
    private final Scope scope;
    private final Label label = new Label();

    CaptureIndicator(CapturePolicy policy, Scope scope) {
        this.policy = policy;
        this.scope = scope;
        label.setMinWidth(Region.USE_PREF_SIZE);
        setPadding(new Insets(3, 10, 3, 10));
        setAlignment(Pos.CENTER_LEFT);
        getStyleClass().add("toolbar");
        getChildren().add(label);
        policy.onChange(() -> {
            if (Platform.isFxApplicationThread()) {
                refresh();
            } else {
                Platform.runLater(this::refresh);
            }
        });
        // Scope tek bir kanca taşır (kaydetme için), bu yüzden kural değişimlerini (boş kapsam uyarısı)
        // saniyede bir yoklayarak izleriz; mod değişimi ise anında yansır.
        Timeline sync = new Timeline(new KeyFrame(Duration.seconds(1), e -> refresh()));
        sync.setCycleCount(Timeline.INDEFINITE);
        sync.play();
        refresh();
    }

    /** Göstergenin metni; modu ve kısıtlı modda kapsamın boş olup olmadığını yansıtır. */
    String text() {
        if (policy.mode() == CapturePolicy.Mode.ALL) {
            return "Recording: all traffic";
        }
        return scope.isEmpty()
                ? "Recording: in-scope traffic only — the scope is empty, so nothing is saved to History"
                : "Recording: in-scope traffic only — out-of-scope requests are not saved to History";
    }

    /** Metni ve rengi güncel mod/kapsam durumuna getirir (FX thread'inde çağrılır). */
    void refresh() {
        label.setText(text());
        label.getStyleClass().removeAll("status-ok", "status-warn");
        label.getStyleClass().add(policy.mode() == CapturePolicy.Mode.ALL ? "status-ok" : "status-warn");
    }
}
