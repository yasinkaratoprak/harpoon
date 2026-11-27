package com.harpoon.cli;

import com.harpoon.core.Engine;
import com.harpoon.core.TlsProfile;
import com.harpoon.core.TlsProfileStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The CLI finds the TLS profile passwords the GUI saved, and keeps everything else in the project folder. */
class CliTlsSecretsTest {

    @TempDir
    Path dir;

    @Test
    void theCliReadsTlsSecretsWhereTheAppWritesThem() throws Exception {
        Path project = Files.createDirectories(dir.resolve("project"));
        Path appData = Files.createDirectories(dir.resolve("app-data"));
        // As the GUI does: profiles in the project, the password under the app's data folder.
        TlsProfileStore gui = new TlsProfileStore(project, appData);
        gui.password("api.test", "gui-saved-secret");
        gui.save(List.of(new TlsProfile("api.test", "Any", null, "", "", false)));

        try (Engine engine = Cli.openEngine(project, appData)) {
            assertEquals("gui-saved-secret", engine.tlsProfiles.password("api.test"));
            assertNull(engine.upstream.tlsContexts().unavailable("api.test"));
        }
        assertTrue(Files.exists(project.resolve("ca.p12")), "the CLI's CA stays in the project folder");
        assertFalse(Files.exists(appData.resolve("ca.p12")), "and is not created in the app's data folder");
        assertFalse(Files.exists(appData.resolve("logs")));
        assertFalse(Files.exists(project.resolve("tls-secrets")), "no second, empty secrets folder in the project");
    }
}
