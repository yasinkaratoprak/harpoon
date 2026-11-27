package com.harpoon.ui;

import org.junit.jupiter.api.Test;

import java.util.UUID;
import java.util.prefs.Preferences;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProjectChooserTest {

    @Test
    void offersWizardOnlyBeforeTheFirstProjectAndMarksItAsSeen() throws Exception {
        Preferences preferences = Preferences.userRoot().node("com/harpoon/test-" + UUID.randomUUID());
        try {
            assertTrue(ProjectChooser.isFirstRun(preferences));
            assertTrue(ProjectChooser.shouldOfferSetupWizard(preferences));
            ProjectChooser.markSetupWizardShown(preferences);
            assertFalse(ProjectChooser.shouldOfferSetupWizard(preferences));
            ProjectChooser.markProjectOpened(preferences);
            assertFalse(ProjectChooser.isFirstRun(preferences));
            assertFalse(ProjectChooser.shouldOfferSetupWizard(preferences));
        } finally {
            preferences.removeNode();
        }
    }
}
