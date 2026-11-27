package com.harpoon.ui;

import javafx.geometry.Rectangle2D;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/** Ekran değişikliklerinde pencere konumu/boyutu kararı (JavaFX başlatılmadan çalışır). */
class WorkspaceLayoutTest {

    private static final Rectangle2D PRIMARY = new Rectangle2D(0, 0, 1920, 1080);
    private static final Rectangle2D SECONDARY = new Rectangle2D(1920, 0, 1920, 1080);

    @Test
    void windowInsideASingleScreenIsRestoredAsSaved() {
        WorkspaceLayout.Placement placement = WorkspaceLayout.resolveWindow(
                new WorkspaceLayout.WindowBounds(100, 120, 1280, 820), List.of(PRIMARY));
        assertNotNull(placement);
        assertEquals(1280, placement.width());
        assertEquals(820, placement.height());
        assertEquals(100, placement.position().getX());
        assertEquals(120, placement.position().getY());
    }

    @Test
    void windowOnAVanishedMonitorFallsBackToTheDefaultPlacement() {
        // Ekran çıkarıldı: konum JavaFX'e bırakılır (ortalanır), boyut korunur.
        WorkspaceLayout.Placement placement = WorkspaceLayout.resolveWindow(
                new WorkspaceLayout.WindowBounds(2100, 100, 1280, 820), List.of(PRIMARY));
        assertNotNull(placement);
        assertNull(placement.position());
        assertEquals(1280, placement.width());
        assertEquals(820, placement.height());
    }

    @Test
    void windowFarOutsideEveryScreenFallsBackToTheDefaultPlacement() {
        WorkspaceLayout.Placement placement = WorkspaceLayout.resolveWindow(
                new WorkspaceLayout.WindowBounds(-5000, -5000, 1280, 820), List.of(PRIMARY));
        assertNotNull(placement);
        assertNull(placement.position());
    }

    @Test
    void secondMonitorPositionIsKeptWhileThatMonitorIsConnected() {
        WorkspaceLayout.Placement placement = WorkspaceLayout.resolveWindow(
                new WorkspaceLayout.WindowBounds(2100, 100, 1280, 820), List.of(PRIMARY, SECONDARY));
        assertNotNull(placement);
        assertEquals(2100, placement.position().getX());
        assertEquals(100, placement.position().getY());
    }

    @Test
    void partlyOffScreenWindowIsMovedBackOntoItsScreen() {
        // 120 px görünür (köşe tutamağı kadar): kalır, ama sağ kenarı ekrana sığacak şekilde geri alınır.
        WorkspaceLayout.Placement placement = WorkspaceLayout.resolveWindow(
                new WorkspaceLayout.WindowBounds(1800, 100, 1280, 820), List.of(PRIMARY));
        assertNotNull(placement);
        assertEquals(640, placement.position().getX());
        assertEquals(100, placement.position().getY());
    }

    @Test
    void sizeIsClampedToTheMinimumAndTheScreen() {
        WorkspaceLayout.Placement tooSmall = WorkspaceLayout.resolveWindow(
                new WorkspaceLayout.WindowBounds(0, 0, 300, 200), List.of(PRIMARY));
        assertNotNull(tooSmall);
        assertEquals(WorkspaceLayout.MIN_WIDTH, tooSmall.width());
        assertEquals(WorkspaceLayout.MIN_HEIGHT, tooSmall.height());

        WorkspaceLayout.Placement tooBig = WorkspaceLayout.resolveWindow(
                new WorkspaceLayout.WindowBounds(0, 0, 5000, 5000), List.of(PRIMARY));
        assertNotNull(tooBig);
        assertEquals(1920, tooBig.width());
        assertEquals(1080, tooBig.height());
        assertEquals(0, tooBig.position().getX());
        assertEquals(0, tooBig.position().getY());
    }

    @Test
    void missingOrInvalidWindowValuesMeanNoPlacement() {
        assertNull(WorkspaceLayout.resolveWindow(
                new WorkspaceLayout.WindowBounds(Double.NaN, 0, 1280, 820), List.of(PRIMARY)));
        assertNull(WorkspaceLayout.resolveWindow(
                new WorkspaceLayout.WindowBounds(0, 0, 0, 820), List.of(PRIMARY)));
        assertNull(WorkspaceLayout.resolveWindow(
                new WorkspaceLayout.WindowBounds(0, 0, 1280, Double.POSITIVE_INFINITY), List.of(PRIMARY)));
        assertNull(WorkspaceLayout.resolveWindow(
                new WorkspaceLayout.WindowBounds(0, 0, 1280, 820), List.of()));
    }
}
