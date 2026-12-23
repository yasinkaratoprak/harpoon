package com.harpoon.cli;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * The {@code harpoon run} entry point. It only wraps {@link Cli#run} with the real streams and {@code System.exit};
 * no JavaFX class is referenced on this path, so the CLI starts without a display. {@link com.harpoon.CoreMain} (the
 * bare proxy) is left untouched.
 */
public final class Main {

    private static final int RUNTIME_ERROR = 3;

    private Main() {
    }

    public static void main(String[] args) {
        // After a signal the JVM would end with 130/143 whatever the run returns, and System.exit blocks while the
        // shutdown hooks run. So the last hook to finish ends the process with the documented code itself.
        int[] code = {RUNTIME_ERROR};
        CountDownLatch returned = new CountDownLatch(1);
        Thread hook = new Thread(() -> {
            try {
                returned.await(Cli.SHUTDOWN_GRACE_MS, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            System.out.flush();
            System.err.flush();
            Runtime.getRuntime().halt(code[0]);
        }, "harpoon-cli-exit-code");
        Runtime.getRuntime().addShutdownHook(hook);
        try {
            code[0] = Cli.run(args, System.out, System.err);
        } catch (Throwable t) {
            t.printStackTrace();   // the launcher would exit with 1, which means "finding at or above --fail-on"
        }
        returned.countDown();
        try {
            Runtime.getRuntime().removeShutdownHook(hook);
        } catch (IllegalStateException e) {
            return;   // a signal came first: the hook ends the process
        }
        System.exit(code[0]);
    }
}
