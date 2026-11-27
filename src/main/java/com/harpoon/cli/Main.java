package com.harpoon.cli;

/**
 * The {@code harpoon run} entry point. It only wraps {@link Cli#run} with the real streams and {@code System.exit};
 * no JavaFX class is referenced on this path, so the CLI starts without a display. {@link com.harpoon.CoreMain} (the
 * bare proxy) is left untouched.
 */
public final class Main {

    private Main() {
    }

    public static void main(String[] args) {
        System.exit(Cli.run(args, System.out, System.err));
    }
}
