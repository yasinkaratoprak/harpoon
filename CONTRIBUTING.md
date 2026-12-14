# Contributing to Harpoon

Thanks for taking the time to improve Harpoon. This file explains how to build it, how to run the
tests and what a good pull request looks like.

## Ground rules

- Harpoon is a security testing tool. Only use it, and only write tests that send traffic,
  against systems you own or are explicitly authorised to test. Tests must target local servers
  started by the test itself, never the internet.
- Security problems go through [SECURITY.md](SECURITY.md), not public issues.
- Be kind; see the [Code of Conduct](CODE_OF_CONDUCT.md).

## Building

You need **JDK 25**. Gradle is provided by the wrapper.

```bash
./gradlew build          # compile, unit tests, shadow jar
./gradlew run            # start the desktop app
./gradlew core           # headless proxy on 127.0.0.1:18080
```

If your default `java` is older, point Gradle at JDK 25: `JAVA_HOME=/path/to/jdk-25 ./gradlew build`.

## Tests

| Task | What it runs |
| ---- | ------------ |
| `./gradlew test` | Unit and protocol tests (excludes the tags below) |
| `./gradlew uiTest` | JavaFX UI tests on the headless Glass platform |
| `./gradlew perfTest` | Performance and UI-stall checks, report in `build/reports/perf.txt` |
| `./gradlew streamingTest` | 1 GiB streaming test with a small heap and leak detection |
| `./gradlew jacocoTestReport` | Coverage report in `build/reports/jacoco/test/html` (also runs after `test`) |

Every change should keep `test` and `uiTest` green. Add a test with each bug fix that fails
without the fix. Prefer waiting on a condition (latch, future, polling with a deadline) over a
fixed `Thread.sleep`, which makes tests slow and flaky.

## Code style

- Java 25, 4-space indentation, UTF-8, LF line endings (see `.editorconfig`).
- Comments, Javadoc, log messages and UI text are written in **English**.
- Keep lines reasonably short (about 120 characters) and keep one statement per line.
- Do not swallow exceptions silently: either handle them, or log them at debug level with a reason.

## Commits and pull requests

- Work on a branch, never directly on `main`.
- Use [Conventional Commits](https://www.conventionalcommits.org/) for messages, for example
  `fix(scanner): use single-shot time-based SQLi payloads` or `docs: correct OOB default ports`.
- Keep a pull request to one topic. Fill in the pull request template, link the issue it closes,
  and add a line to the `Unreleased` section of [CHANGELOG.md](CHANGELOG.md).
- CI must pass before merge. CI builds and tests on Linux, macOS and Windows, and runs CodeQL,
  an OSV dependency scan of the SBOM and a gitleaks secret scan. The Windows job does not block
  a merge yet: many tests leave files open under `@TempDir`, which Windows refuses to delete, so
  about 100 tests fail there. Fixes for that are welcome.

## Reporting bugs and requesting features

Use the issue templates. For bugs, include the Harpoon commit, OS, JDK and the exact steps; for
features, describe the testing problem you want to solve before the solution.
