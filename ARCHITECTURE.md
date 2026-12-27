# HygieneMojo Plugin - Architecture

## Overview

HygieneMojo is an open-source Maven plugin designed to identify project hygiene, build-quality, and release-readiness issues in Maven projects.

The plugin acts as a quality gate by analyzing project structure, metadata, dependencies, source files, and build configuration before artifacts are released.

### Goal

Provide developers and teams with a simple command to validate project health:

```bash
mvn hygiene:check
```

Example output:

```text
[INFO]   HygieneMojo Report
[INFO] ──────────────────────────────────────────
[WARNING]   [HM-GOV-002 FileExistenceValidator] LICENSE not found. Expected one of: [LICENSE, LICENSE.txt, LICENSE.md, COPYING]
[WARNING]   [HM-DEP-004 DuplicateDependencyValidator] Duplicate dependency in <dependencies>: org.slf4j:slf4j-api:jar declared 2 times with versions [2.0.1, 2.0.9] — Maven keeps only the last declaration.
[INFO]   [HM-DEP-005 PluginVersionPinningValidator] Plugin without explicit version: org.apache.maven.plugins:maven-jar-plugin — version is inherited from the Maven distribution and changes when Maven is upgraded.
[WARNING]   [HM-DEP-005 PluginVersionPinningValidator] Plugin without explicit version: org.codehaus.mojo:exec-maven-plugin — Maven resolves whatever is newest, pin the version for reproducible builds.
[INFO] ──────────────────────────────────────────
[INFO]   Summary: 0 error(s)  3 warning(s)  1 info(s)
[INFO] ──────────────────────────────────────────
[INFO] HygieneMojo: report written to /work/demo/target/hygiene-report.json
[INFO] HygieneMojo: SARIF report written to /work/demo/target/hygiene-report.sarif
```

---

# Problem Statement

Many Maven projects accumulate issues that are not caught by the standard build lifecycle:

* Missing documentation
* Missing licensing information
* SNAPSHOT dependencies and version ranges in release builds
* Missing plugin versions
* Duplicate dependency declarations
* Large accidentally committed files
* Committed credentials and sensitive files
* Unresolved merge conflict markers

These issues often surface late in the release process and may impact maintainability, reproducibility, legal compliance, and build quality.

HygieneMojo aims to detect these issues early and provide clear, actionable feedback.

---

# Project Objectives

* Provide automated project hygiene validation for Maven projects.
* Support configurable severity levels and validation policies.
* Integrate naturally into existing Maven workflows.
* Produce clear reports suitable for both local development and CI/CD environments.
* Remain lightweight, extensible, and easy to adopt.

---

# Design Principles

* **Policy as code.** Repository standards are executable, not only documented, and problems are found on the developer's machine, before a review or a release.
* **Validators are pure.** A validator reads the project and returns findings. It never logs, never mutates shared state, and never decides the build outcome.
* **Run everything, then decide.** Every enabled validator runs before the build result is determined, so one execution shows every problem.
* **No runtime dependencies.** The plugin ships with nothing beyond the Maven APIs (all `provided`). JSON and SARIF are written by hand.
* **Local and deterministic by default.** No telemetry, and no network calls unless `checkVulnerabilities` is on. The only external process is `git`: to find out which files are committed or ignored, and for commit validation, baseline mode, the history scan and the migration check.
* **Never echo secrets.** Secret findings report the file and line, never the value.

[docs/decisions](docs/decisions/index.md) has the reasons for the choices that are hard to change.

---

# High-Level Architecture

## Execution Flow

[FlowUpdated.excalidraw](FlowUpdated.excalidraw) shows the same flow as a drawing. Open it on [excalidraw.com](https://excalidraw.com).

```text
mvn hygiene:check   (or any build reaching the validate phase)
    |
    v
HygieneMojo.execute()
    |
    +-- skip=true? --> stop
    |
    v
Build HygieneConfiguration from @Parameter fields
    |
    v
Build ValidationContext (project, config, reactor, local repository, offline flag)
    |
    v
Read hygiene-waivers.json, a mistake in it stops the build here
    |
    v
For each registered HygieneValidator
    |-- ROOT_ONLY validator in a non-root module? --> skip
    |-- validate(context) --> List<Finding>
    |-- exception? --> log it, continue with the next validator
    |
    v
For each HygieneRule found by ServiceLoader   (enableSpiRules)
    |-- same scope and exception handling
    |
    v
Drop findings of disabled rules     (disabledRules)
    |
    v
Baseline filter: drop findings in unchanged code    (baseline)
    |
    v
Waivers: drop findings that are accepted for now    (hygiene-waivers.json)
    |
    v
Policy profile: remap or filter severities          (profile)
    |
    v
Print report to the Maven log
    |
    v
Write target/hygiene-report.json     (generateReport)
Write target/hygiene-report.sarif    (generateSarif), and the one of the root module again
    |
    v
Enforce policy: failOnError / failOnWarning --> MojoFailureException
```

Reports are written before the policy is enforced, so a failed build still leaves both reports behind for CI to upload.

## Package Layout

```text
io.github.hygienelabs.hygiene
├── HygieneMojo                     the `check` goal, orchestration and build policy
├── json
│   ├── Json                        string escaping shared by everything that writes JSON
│   └── JsonReader                  minimal parser for OSV responses and SBOM files
├── model
│   ├── Finding                     severity, validator, message, ruleId, location
│   ├── FindingLocation             file path (module-relative) + optional line range
│   ├── Severity                    INFO, WARNING, ERROR
│   ├── HygieneConfiguration        user configuration handed to validators
│   ├── PolicyProfile               DEFAULT, STRICT, RELAXED, SECURITY_ONLY
│   ├── ProfileOverrides            applies a profile to a list of findings
│   ├── ValidationContext           project + configuration + facts about the Maven session
│   └── Waiver                      one entry of hygiene-waivers.json
├── report
│   ├── HygieneReport               findings + summary counts
│   ├── HygieneReportWriter         target/hygiene-report.json
│   ├── SarifReportWriter           target/hygiene-report.sarif
│   └── ReactorFindings             findings of all modules, for the SARIF file of the root
├── spi
│   ├── HygieneRule                 the contract for custom rules
│   ├── AbstractHygieneRule         base class, runs per module by default
│   └── FileUtils                   file helpers for rule authors
└── validator
    ├── HygieneValidator            the validator contract
    ├── ValidationScope             ROOT_ONLY or PER_MODULE
    ├── *Validator                  one class per policy concern (22)
    ├── ValidatorFileUtils          directory skipping, file reading, relative paths
    ├── RepositoryFiles             the files that are, or would be, committed
    ├── PomModels                   access to the raw (pre-inheritance) pom
    ├── DeclaredVersions            versions of parents, plugins and managed dependencies
    ├── PomLocations                pom line numbers for model elements
    ├── LocalRepositoryPoms         licenses from dependency poms and their parents
    ├── LicenseNames                pom license names and urls to SPDX ids
    ├── OsvClient                   OSV.dev batch query and vulnerability lookup
    ├── GitDiff                     files and lines changed since a baseline branch
    ├── DiffLines                   added lines of a git diff or git log -p
    ├── GitFiles                    tracked, untracked and ignored files
    ├── GitignorePatterns           matches paths like git does, for projects without git
    ├── SecretPatterns              decides whether a line holds a credential
    ├── AgentFiles                  which files are read by AI agents
    ├── McpServer                   finds the package an MCP server command downloads
    ├── JsonComments                removes comments and trailing commas from JSON
    ├── Texts                       shortens long texts for a message
    └── EntropyUtils                Shannon entropy for secret detection
```

---

# Core Components

## HygieneMojo

The plugin entry point, registered as the `check` goal and bound to the `validate` phase by default.

Responsibilities:

* Receive Maven-injected parameters and turn them into a `HygieneConfiguration`.
* Build the `ValidationContext`.
* Run every registered validator, honouring its scope.
* Print findings. The Maven log level (INFO/WARN/ERROR) carries the severity, so the message itself doesn't repeat it.
* Write the JSON and SARIF reports.
* Fail the build according to `failOnError` and `failOnWarning`.

Built-in validators are registered explicitly in `buildValidators()`. Custom rules are discovered with `ServiceLoader` (see Custom Rules).

---

## ValidationContext

The single read-only object passed to every validator.

* `getProject()`: the `MavenProject`, giving access to the effective model and the raw model.
* `getProjectRoot()`: the module base directory.
* `getConfiguration()`: the `HygieneConfiguration`.
* `getMaxFileSizeMb()`: the large-file threshold.
* `isExecutionRoot()`: whether this module is where Maven was started (see Multi-Module Builds).
* `getLocalRepositoryDir()`: Maven's local repository, or null.
* `isReactorModule(...)`: whether a dependency, or a groupId, artifactId and version, is a module of the current build.
* `isOffline()`: whether Maven runs with `-o`.

It is created once per module execution with a builder that validates its inputs.

---

## HygieneConfiguration

Plain configuration holder populated by the mojo. Two conventions apply to list settings:

* `additional*` lists **extend** a validator's built-in defaults, via `HygieneConfiguration.merge`.
* `readmeCandidates` and `licenseCandidates` **replace** the defaults when non-empty, via `overrideOrDefault`.

Numeric setters reject invalid values (`commitCheckCount < 1`, `entropyThreshold <= 0`, `osvTimeoutSeconds < 1`).

---

## HygieneValidator

```java
public interface HygieneValidator {

    List<Finding> validate(ValidationContext context);

    default ValidationScope scope() {
        return ValidationScope.PER_MODULE;
    }
}
```

Each validator handles exactly one policy concern and returns an immutable list of findings. It is easy to test in isolation: build a context around a temporary directory, call `validate`, and assert on the findings.

---

# Validators

| Rule ID | Validator | Scope | Reads | Default severity |
|---------|-----------|-------|-------|------------------|
| `HM-GOV-001` | FileExistenceValidator (README) | root | filesystem | WARNING |
| `HM-GOV-002` | FileExistenceValidator (LICENSE) | root | filesystem | WARNING |
| `HM-GOV-003` | GitignoreValidator | root | `.gitignore` | WARNING / INFO |
| `HM-GOV-004` | SbomExistenceValidator (missing, opt-in) | root | `target/` | WARNING |
| `HM-GOV-005` | SbomExistenceValidator (empty, opt-in) | root | `target/` | WARNING |
| `HM-GOV-006` | ReadmeVersionValidator | root | `README.md` + `git tag` | WARNING |
| `HM-DEP-001` | SnapshotDependencyValidator | module | effective + raw model | ERROR / WARNING |
| `HM-DEP-002` | DependencyVersionPinningValidator (ranges, `LATEST`, `RELEASE`) | module | effective + raw model | ERROR / WARNING |
| `HM-DEP-003` | DependencyVersionPinningValidator (test scope) | module | effective model | WARNING |
| `HM-DEP-004` | DuplicateDependencyValidator | module | raw model | WARNING |
| `HM-DEP-005` | PluginVersionPinningValidator | module | raw + effective model | WARNING / INFO |
| `HM-SEC-001` | HardcodedSecretValidator (regex) | root | source files | ERROR |
| `HM-SEC-002` | HardcodedSecretValidator (entropy) | root | source files | WARNING |
| `HM-SEC-003` | SensitiveFileValidator | root | filesystem + git, `.gitignore` without git | ERROR |
| `HM-SEC-004` | CommitHistoryValidator (opt-in) | root | `git log -p` | ERROR / INFO |
| `HM-SRC-001` | MergeConflictValidator | root | source files | ERROR |
| `HM-SRC-002` | SystemOutValidator (opt-in) | root | `*.java` | WARNING |
| `HM-SRC-003` | TodoCommentValidator (opt-in) | root | source files | INFO / WARNING |
| `HM-SRC-004` | HiddenCharacterValidator | root | source and text files | ERROR / WARNING |
| `HM-BLD-001` | JavaVersionConsistencyValidator | module | effective model properties | WARNING / INFO |
| `HM-BLD-002` | LargeFileValidator | root | filesystem | WARNING |
| `HM-SCM-001` | ConventionalCommitValidator (opt-in) | root | `git log` | WARNING / INFO |
| `HM-AI-001` | AgentConfigValidator (unpinned MCP server) | root | MCP configuration | WARNING |
| `HM-AI-002` | AgentConfigValidator (credential) | root | MCP configuration | ERROR |
| `HM-AI-003` | AgentConfigValidator (unrestricted agent) | root | `.claude/settings.json` | WARNING |
| `HM-AI-004` | AgentConfigValidator (local path) | root | AI agent files | INFO |
| `HM-DB-001` | MigrationValidator (edited or deleted, opt-in) | root | filesystem + git | ERROR / INFO |
| `HM-DB-002` | MigrationValidator (same version, opt-in) | root | filesystem + git | ERROR |
| `HM-DB-003` | MigrationValidator (lower version, opt-in) | root | filesystem + git | WARNING |
| `HM-LIC-001` | LicenseComplianceValidator (none declared, opt-in) | module | dependency poms | WARNING |
| `HM-LIC-002` | LicenseComplianceValidator (denied, opt-in) | module | dependency poms | ERROR |
| `HM-LIC-003` | LicenseComplianceValidator (unknown or not allowed, opt-in) | module | dependency poms | WARNING |
| `HM-VLN-001` | VulnerabilityCheckValidator (opt-in) | module | OSV.dev | ERROR / WARNING |
| `HM-VLN-002` | VulnerabilityCheckValidator (API unavailable) | module | OSV.dev | INFO |

Rule IDs are stable identifiers. The prefix groups them by category: `GOV` governance, `DEP` dependencies, `SEC` security, `SRC` source, `BLD` build, `SCM` source control, `LIC` licenses, `VLN` vulnerabilities, `AI` files for AI agents, `DB` database migrations. Custom rules should use their own prefix instead of `HM`. New rules take the next free number in their category, and existing IDs are never reused.

## Effective Model vs Raw Model

Maven exposes two views of a pom:

* The **effective model** (`project.getModel()`, `project.getDependencies()`) is the result after inheritance, interpolation and default injection. It is the right view for "what will the build actually use", such as SNAPSHOT versions or version ranges.
* The **raw model** (`project.getOriginalModel()`, via `PomModels.raw`) is what the user actually wrote in this `pom.xml`.

Three checks need the raw model, because the effective model hides the problem:

* **Duplicate dependencies.** Maven merges duplicates and keeps only the last declaration, so the effective model never contains one.
* **SNAPSHOT and floating versions of parents, plugins and managed dependencies.** The effective model contains the plugins of the super POM and everything an imported BOM manages, which is not what this project declares. `DeclaredVersions` reads the raw model and fills in properties. A parent counts only when it comes from a repository.
* **Missing plugin versions.** Maven fills in versions for lifecycle plugins and resolves the rest, so every effective plugin has a version.

`PluginVersionPinningValidator` uses both views. It finds unversioned plugins in the raw model, then checks the effective `<pluginManagement>`:

* A version managed by the user or a parent POM is fine.
* A version supplied only by Maven's super POM or lifecycle bindings is reported as INFO, because it changes when Maven is upgraded.
* Anything else is reported as WARNING.

## File-Scanning Validators

Validators that walk the tree share `ValidatorFileUtils`:

* `target`, `.git`, `.idea`, `.mvn` and `node_modules` are always skipped, plus anything in `additionalSkipDirectories`. So is a folder below the project root with its own `.git`, which is a submodule or another clone. A package named `target` is scanned: it is below `src/*/java`, `kotlin`, `groovy` or `scala` and has no `pom.xml` next to it.
* The secret, hidden character, AI agent and migration checks use `RepositoryFiles`, which also leaves out what git ignores. It does include `.mvn`, because `jvm.config` and `maven.config` can hold credentials.
* `src/test` at any depth is skipped by the secret, sensitive-file, console-output and TODO scans, because test fixtures legitimately contain fake credentials, certificates and debug output.
* Files that can't be decoded as text (binaries) are skipped without an error.
* Symbolic links are not followed, because git stores a link and not what it points to. `RepositoryFiles` lists a link as one entry, as git does, but never reads the text behind it.
* Paths in findings are relative to the module root and always use `/`.

## Secret Detection Pipeline

`HardcodedSecretValidator` picks the files, `SecretPatterns` decides line by line:

```text
line
  |-- comment (//, #, *, <!--)?          --> skip
  |-- token of a known provider?         --> ERROR HM-SEC-001, next line
  |-- bundled script (line > 500 chars)? --> skip the rest
  |-- PEM private key?                   --> ERROR HM-SEC-001, next line
  |-- credential assignment?             --> ERROR HM-SEC-001, next line
  |     config files: any value
  |     quoted keys:  not a label such as "password": "Password", and not a version (JSON)
  |     code files:   string literals only, and not the name of a setting or a message
  |     not when the value is a placeholder (${, changeme, ...)
  |-- entropy enabled, not a script, lockfile, checksum, commit pin or image digest?
        take the value after the first '=' or ':'
        find base64 runs >= 20 chars with entropy >= threshold
        find hex runs    >= 20 chars with entropy >= threshold - 1.5
        drop runs that look like character-set constants (6+ consecutive code points)
        any left?                        --> WARNING HM-SEC-002 (one per line)
```

The placeholder check looks at the value only. A comment such as `# example` behind a real password doesn't hide it.

Provider tokens are searched as fixed text first and only then with their pattern, because generated files can have lines of several hundred thousand characters. `HardcodedSecretValidatorTest` has a time limit for such lines.

Code is treated differently because `token = parseToken(input)` looks like an assignment of a credential but can't be one. A PEM header in code counts only when a key body follows on the same or the next line, since code that reads keys mentions the header too.

Regex matches are high-confidence and fail the build. Entropy is probabilistic (it can flag hashes or other random-looking values), so it stays at WARNING. Note that a 20-character string can never exceed log2(20) ≈ 4.32 bits/char, so short IDs such as AWS key IDs rely on the regex.

## Sensitive Files

`SensitiveFileValidator` collects candidates by name and then asks git about them (`GitFiles`). A tracked file is reported whatever `.gitignore` says, an ignored one is not reported, and an untracked one is reported because the next `git add` would commit it. If git can't answer, or the project sits in an ignored directory of another repository, the root `.gitignore` is matched directly with `GitignorePatterns`.

## Secrets in the History

`CommitHistoryValidator` runs `git log -p` from the merge base with `baselineBranch` to `HEAD` and checks every added line with `SecretPatterns`. A line that is still in the file is left to `HardcodedSecretValidator`, so nothing is reported twice. Commits that are already on the branch are not checked, because the author of a pull request can't change them anymore.

## Hidden Characters

`HiddenCharacterValidator` looks for three groups:

* Characters that change the text direction. They are an ERROR in code and in files for AI agents. In other text files they are a WARNING, because Arabic and Hebrew texts can need them.
* Tag characters and rows of variation selectors. They can carry a whole hidden text, so they are an ERROR everywhere. One variation selector belongs to an emoji, and the flags of England, Scotland and Wales are spelled with tag characters. Both are fine. A row of one and the same selector says nothing, so it is only a WARNING, except for the rare ones from U+E0100 on.
* Zero-width and blank characters, a WARNING, because they often come from copy and paste. Joiners are left out, since emoji and several languages need them.

The names of all files are checked too, with the rules for code. A folder is reported once and not for every file in it.

## AI Agent Files

`AgentConfigValidator` reads the MCP servers from `.mcp.json`, `mcp.json` (Cursor, VS Code) and `.gemini/settings.json`. `McpServer` knows the launchers that download a package at every start and finds the package among their options. A server that starts something local is not checked. Settings that have no effect in a committed file are not checked either.

## Database Migrations

`MigrationValidator` compares the versioned Flyway migrations with the merge base, to find edited and deleted ones, and with the tip of the branch, to find a version that somebody else merged in the meantime. Versions are compared per `db/migration` folder, subfolders included, as Flyway reads them too. A folder named after a database (`h2`, `postgresql`, the names Spring Boot uses for `{vendor}`, and the short names `postgres` and `mssql`) and the `db/migration` of another module keep their own versions, because a project can have the same migrations for several databases. So do folders such as `master/` and `tenant/` that already share a version on the branch: Flyway would not start if it read them together, so they must be run separately. When the branch can't be read, as in a shallow clone, each folder is compared on its own. The message names each file with its subfolder. Repeatable (`R__`) and undo (`U1__`) migrations are left out.

## SNAPSHOT Dependencies

Modules of the same build are released together, so they are not reported. They are recognized by the full reactor (`getAllProjects`, which also covers `-pl`), or by having the project's own groupId and version, because the reactor has only one entry when Maven runs inside a module.

## Commit Validation

`ConventionalCommitValidator` is disabled unless `validateCommits=true`. It runs `git log --no-merges --format=%s -n <count>` and reads only its standard output; git's warnings and errors go to stderr, which is discarded, so they are never taken for commit subjects. It returns a single INFO finding when the directory is not a git work tree or git is unavailable, and nothing for a repository with no commits yet. Git-generated `Merge ...` and `Revert "..."` subjects are ignored. The parsing is in a package-private method so it can be tested without a repository.

## License Compliance

A dependency's license is not in the project's model, it is in the dependency's own pom. `LocalRepositoryPoms` reads that pom from the local repository and follows `<parent>` until it finds a `<licenses>` section, because many libraries declare it only in a parent. A pom that isn't there gives "could not be determined" (`HM-LIC-003`), which is kept apart from "no license declared" (`HM-LIC-001`).

`LicenseNames` maps names and URLs to SPDX ids. Names without a version, such as "LGPL" or "BSD License", are deliberately not guessed and are reported as unrecognized. The configured lists go through the same mapping, so either spelling works there.

Several `<license>` entries mean the user may choose one. Denied licenses are removed first, and the dependency fails only if nothing is left.

## Vulnerability Check

`OsvClient` sends one `POST /v1/querybatch` for all direct dependencies, following pagination. That endpoint returns only ids, so summary and severity come from one `GET /v1/vulns/{id}` per distinct vulnerability. If such a lookup fails, the vulnerability is still reported, with severity UNKNOWN.

The severity is GitHub's rating (`database_specific.severity`). CRITICAL and HIGH become ERROR, everything else WARNING. Entries with a `MAL-` id are malicious packages. They have no rating and are always an ERROR. When the batch request fails or Maven is offline, the result is a single INFO finding.

---

# Baseline Mode

`GitDiff` lists the files that differ from the merge base with `baselineBranch`, plus untracked files, as absolute paths, and the line numbers that were added or changed. The mojo resolves each finding's module-relative path against the module directory. Comparing absolute paths matters because every module has a `pom.xml`.

* Rules in `LINE_RULES` depend on nothing but the line they point at, so their findings are kept when that line changed. All others are kept when the file changed: a pom finding can be caused by a property in another place.
* Findings without a location are kept. So is `HM-VLN-001`, because a vulnerability can be published without any change to the pom, and the findings of the history and migration checks, which compare with the branch themselves.
* If git can't answer (no repository, unknown branch, shallow clone), all findings are reported with a warning. An empty list of changes is different: it suppresses every finding that has a file.

The filter runs before the waivers, the profile, the reports and the build policy, so all of them see the same findings.

---

# Waivers

`Waiver.read` loads `hygiene-waivers.json` from the directory Maven was started from, before any check runs. It is strict: an unknown key, a missing reason or a date that doesn't exist is a configuration error, because a waiver with a typo would either hide too much or nothing. Only the default file may be missing.

A valid waiver removes the finding and logs it with its reason. An expired one leaves the finding in and adds the date to its message, so the reason for a build that fails overnight is visible. Dates are compared in UTC, so that all machines agree.

---

# Policy Profiles

`ProfileOverrides` runs after the baseline filter and the waivers. `STRICT` raises each severity one level, `RELAXED` lowers it one level, and `SECURITY_ONLY` keeps a fixed set of rule IDs at their own severity. A new security rule must be added to that set.

---

# Custom Rules

Custom rules implement `spi.HygieneRule` and are listed in `META-INF/services`. The mojo loads them with its own class loader, which includes the `<dependencies>` declared on the plugin.

* The contract is separate from `HygieneValidator`, so the internal interface can change without breaking rule authors. The public surface is the `spi` and `model` packages plus `ValidationScope`.
* Findings are always reported under the rule's `displayName()`. One without a rule ID gets the rule's `ruleId()`.
* A registration that can't be loaded, or a rule that throws, is logged and skipped. Linkage errors are caught too, because a rule may be compiled against another plugin version.

---

# Multi-Module Builds

In a reactor build the mojo runs once per module. Repository-wide checks scan the whole tree from wherever they start, so running them in every module would repeat the same findings, and a module without its own README would report it as missing.

Each validator therefore declares a `ValidationScope`:

* `ROOT_ONLY`: runs only where `MavenProject.isExecutionRoot()` is true. These are the file existence, `.gitignore`, secret, sensitive-file, large-file, merge-conflict, `System.out`, TODO, hidden character, AI agent, commit, history, migration, SBOM and README version validators.
* `PER_MODULE`: runs in every module. These are the model checks: SNAPSHOTs, version ranges, test scope, duplicates, plugin versions, Java version, licenses and vulnerabilities.

```text
parent (execution root)      ROOT_ONLY + PER_MODULE   scans the whole tree, including modules
├── module-a                 PER_MODULE only
└── module-b                 PER_MODULE only
```

Running `mvn -pl module-b` from the root leaves the root project out of the reactor, so repository-wide checks don't run in that invocation. The first module of such a build logs one warning about it, and so does a build whose root project doesn't declare the plugin (`HygieneMojo.warnWhenRepositoryChecksAreSkipped`). A goal given on the command line runs in every project, the root included, so it gets no warning.

---

# Findings Model

```java
public record Finding(
        Severity severity,
        String validatorName,
        String message,
        String ruleId,             // nullable
        FindingLocation location   // nullable
) {}
```

`Finding.of(...)` factories exist for 3, 4 and 5 arguments. Severity, validator name and message are required and must not be blank.

```java
public record FindingLocation(String filePath, int startLine, int endLine) {}
```

* `FindingLocation.at(path, line)`: a single line.
* `FindingLocation.range(path, start, end)`: a line range.
* `FindingLocation.file(path)`: the whole file (`startLine == 0`), used for sensitive files, large files and pom-level findings without a line.

Backslashes are normalized to `/` on construction. Dependency and plugin findings get real pom line numbers from Maven's input-location tracking (`PomLocations`). When an element was inherited, the location points at the parent pom that declared it.

---

# Severity Classification

## INFO

Informational observations. Never fail the build.

Examples: TODO count below the threshold, a lifecycle plugin version supplied by Maven, missing recommended `.gitignore` patterns.

## WARNING

Issues that should be addressed but do not block the build unless `failOnWarning=true`.

Examples: missing README or LICENSE, duplicate dependencies, large files, high-entropy strings, unpinned MCP servers, non-conventional commits.

## ERROR

Issues that affect release quality, security or reproducibility. They fail the build while `failOnError=true` (the default).

Examples: SNAPSHOT dependencies, version ranges, hardcoded secrets, unignored sensitive files, merge conflict markers, hidden characters in code, edited migrations.

---

# Reporting

## Console

One line per finding in the format `[RULE-ID ValidatorName] message`, followed by a summary of counts.

## JSON — `target/hygiene-report.json`

```json
{
  "project": "com.example:demo:1.0.0",
  "timestamp": "2026-12-17T10:00:00Z",
  "passed": false,
  "summary": { "errors": 1, "warnings": 0, "infos": 0 },
  "findings": [
    {
      "severity": "ERROR",
      "validator": "SnapshotDependencyValidator",
      "ruleId": "HM-DEP-001",
      "message": "SNAPSHOT dependency detected: ...",
      "location": {"file": "pom.xml", "startLine": 27, "endLine": 27}
    }
  ]
}
```

`passed` is true when there are no ERROR findings. `location` is omitted when a finding has none.

## SARIF 2.1.0 — `target/hygiene-report.sarif`

Built for GitHub Code Scanning:

* `tool.driver.version` is the plugin's own version, taken from the plugin descriptor.
* `tool.driver.rules` lists each rule ID that occurs, once, with a name, short description and default level. Results refer to rules by `ruleIndex`.
* Severities map to SARIF levels: ERROR → `error`, WARNING → `warning`, INFO → `note`.
* Every result has a location, because Code Scanning rejects results without one. Findings without a file fall back to the module's `pom.xml`.
* URIs are relative to the directory Maven was started from (`%SRCROOT%`), not to the module, so module findings resolve to the right file in the repository.
* Every module writes its own file, and the root module's file has the findings of all modules, because that is the one that gets uploaded. The modules are built after the root, so `ReactorFindings` collects the findings on the root project and the file is written again after each module. It stays complete when a later module fails.

---

# Configuration

Every parameter has a `hygiene.*` property, so it can be set in the pom or on the command line. The full table is in [docs/configuration.md](docs/configuration.md).

```xml
<configuration>
    <failOnError>true</failOnError>
    <failOnWarning>false</failOnWarning>
    <maxFileSizeMb>10</maxFileSizeMb>
    <entropyThreshold>4.5</entropyThreshold>
    <validateCommits>false</validateCommits>
</configuration>
```

---

# Adding a Validator

1. Implement `HygieneValidator` in the `validator` package and return `List.copyOf(findings)`.
2. Pick a rule ID in the right category and pass it to `Finding.of(...)`, with a `FindingLocation` whenever there is a file to point at.
3. Override `scope()` to return `ROOT_ONLY` if the check scans the repository rather than the module's model.
4. Read the raw model through `PomModels.raw` if the check is about what the user wrote rather than what Maven resolved.
5. Register it in `HygieneMojo.buildValidators()` and add its rule to the catalog in `SarifReportWriter`.
6. Add a `*ValidatorTest` and, if it changes build behaviour, assertions in an integration test under `src/it`.
7. Add it to the tables in [docs/rules.md](docs/rules.md) and this document, and write its page in `docs/rules`. `RulePagesTest` runs all examples of the page, so copy the form of another one.
8. Let it start off by default, or as a WARNING, see [When a rule can start to fail your build](docs/rules.md#when-a-rule-can-start-to-fail-your-build).

---

# Testing Strategy

* **Unit tests** (`src/test`, JUnit Jupiter + AssertJ): one test class per validator, model class and report writer. Validators are tested against `@TempDir` projects built with the `TestProjects` helper. Report tests parse the output with Jackson (test scope only) to prove the JSON is valid.
* **Integration tests** (`src/it`, `maven-invoker-plugin`): real Maven builds of fixture projects, checked by `verify.groovy`.
  * `clean-project` passes with no findings.
  * `dirty-project` fails, with every expected rule ID, correct SARIF locations, a valid and an expired waiver.
  * `duplicate-dependency` checks `HM-DEP-004`. It is skipped on Maven 3.10 and newer, which refuse such a pom themselves.
  * `custom-rule-project` runs a rule from the `custom-rule` jar, which is built first.
  * `multi-module` checks scoping, that SARIF paths are relative to the reactor root and that the SARIF file of the root has all findings.

  Violations such as conflict markers, secrets and `.env` are generated by `setup.groovy` at test time, so this repository never contains them.
* **Fuzz tests** (`src/fuzz`, Jazzer, profile `fuzz`): random input for the code that reads files of a project, such as the JSON reader, the `.gitignore` rules, the secret patterns and the MCP server commands. They check that nothing crashes or hangs and that no password reaches a message. CI runs each one once, `fuzz.yml` searches for two minutes each after a change on `main` and once a week.
* **Coverage**: JaCoCo report at `target/site/jacoco`.
* **Self-check**: CI installs the freshly built plugin and runs `hygiene:check` against this repository.

```bash
./mvnw verify    # unit tests + integration tests + coverage
```

---

# Build and Release

* Java 17 baseline (`maven.compiler.release=17`), Maven 3.6.3+ to use the plugin. The Maven wrapper (`mvnw`) has the Maven version that builds it, with a checksum.
* CI (`.github/workflows/ci.yml`) runs on every pull request and on `main`. It runs `mvn clean verify` on JDK 17, 21 and 25, and on Windows, the integration builds with Maven 3.6.3, the self-check with license validation, an informational vulnerability check, a release build without signing that has to give the same jars and SBOM twice, the fuzz tests, a commit message check, a check of the changelog entry, a check of the spelling, the links and the website, a security check of the workflows with zizmor (`.github/zizmor.yml` has the exceptions and their reasons) and a dependency review. The SARIF report goes to Code Scanning. `CI passed` sums up all jobs, so it is the only one the branch ruleset needs to require.
* `mvn verify` fails when line coverage drops below 90%.
* CodeQL (`.github/workflows/codeql.yml`) scans the Java code and the workflows. Dependabot opens weekly update PRs for Maven dependencies and GitHub Actions.
* **Real projects** (`.github/workflows/real-projects.yml`) runs the plugin before and after a change on the projects in `.github/real-projects.txt` and shows the difference in the job summary. It also warns when the plugin got much slower. After the merge, the helper bot tells the contributor what their change does there. Started by hand, it compares `main` with the last release.
* Small bots: `claim.yml` assigns an issue to whoever comments `take`, up to three per person (issues with a merged pull request by that person no longer count), and explains that to people who ask in a sentence, `pull-requests.yml` labels pull requests by the type in their title and runs the helper bot (`.github/scripts/helper-bot.py`), which keeps one comment on each pull request of a contributor that says what happens next, `waiting.yml` reminds authors who have to answer (`waiting.py`), and `scorecard.yml` rates how well the repository is protected. None of them runs code from a pull request.
* The helper bot is the GitHub App `console-mojoAdmin`, so that contributors get all comments of `pull-requests.yml`, `claim.yml`, `forgotten.yml`, `take-back.yml` and `waiting.yml` from the same bot. Without the app, or when it can't sign in, these workflows write as `github-actions[bot]`. The app needs the permission to write issues and pull requests and no webhook, and has to be installed on this repository. Its client ID goes into the variable `MOJO_CLIENT_ID` and its private key into the secret `MOJO_PRIVATE_KEY`.
* After a review asked for changes, it is the author's turn until they write something or change something of their own. The bot compares the pull request with the version that was reviewed (`pulls.py`), so merging `main` or moving the changelog entry doesn't count.
* Checks start by themselves for everybody except people whose GitHub account is new (Settings → Actions → General). Auto-merge is on, so a maintainer can approve while the checks still run and press **Enable auto-merge**. A new push by the author removes the approval. The helper bot says so in its comment.
* The helper bot does three more things. It starts CI again, at most twice, when Maven Central refused a download, or Maven itself couldn't be downloaded (`restart.py`). It keeps an issue with the merge plan (`merge-plan.py`): which pull requests are ready, in which order they fit together, and which ones change the same lines. For that it merges them in memory with `git merge-tree`, it never runs code from them. And after a release it tells contributors that their work is out (`release-thanks.py`).
* Actions are pinned to a commit, because a tag can be moved. Dependabot updates the commit and the version behind it.
* `forgotten.yml` asks people who took an issue and went quiet after two weeks, and frees the issue when there is no answer for another week. An open pull request that mentions the issue counts as news.
* `take-back.yml` is a button for maintainers (Actions → Take back issues → Run workflow). It takes a person off all their open issues and writes the reason in a red box on each one. For somebody who has to be blocked, run it before the block, because GitHub removes a blocked person from all issues without a comment.
* `.bestpractices.json` has the answers for the [OpenSSF Best Practices badge](https://www.bestpractices.dev). The website reads them from there, so change them together with what they describe.
* `action.yml` is the GitHub Action. The self-check uses it, so each pull request tests it. Its default version is set with each release.
* `website.yml` publishes `docs` as a website after each merge. Before that, `contributors.py` writes everyone with a merged pull request on the contributors page and draws the picture for the README and a badge for each person (`badge.py`). The helper bot shows the badge to people after their first merge. `website` has its start page and its look, without any library. `gate.js` there draws the gate with WebGL. `links.yml` looks for dead links once a week.
* Source and javadoc jars, the SBOM, GPG signing and Central publishing are in the `release` profile, so normal builds need no signing key. `project.build.outputTimestamp` makes the jars and the SBOM reproducible, and the release workflow signs a proof of origin. [RELEASING.md](RELEASING.md) describes a release.

---

# Repository Structure

```text
hygieneMojo
│
├── .github
│   ├── ISSUE_TEMPLATE
│   ├── scripts
│   └── workflows
├── changelog.d
├── docs
│   ├── decisions
│   ├── images
│   ├── rules
│   └── schema
├── website
├── src
│   ├── main/java/io/github/hygienelabs/hygiene
│   │   ├── json
│   │   ├── model
│   │   ├── report
│   │   ├── spi
│   │   └── validator
│   ├── test/java/io/github/hygienelabs/hygiene
│   ├── fuzz/java/io/github/hygienelabs/hygiene
│   └── it
│       ├── clean-project
│       ├── custom-rule
│       ├── custom-rule-project
│       ├── dirty-project
│       ├── duplicate-dependency
│       ├── multi-module
│       └── settings.xml
│
├── CODE_OF_CONDUCT.md
├── CONTRIBUTING.md
├── AI_POLICY.md
├── AGENTS.md
├── action.yml
├── mkdocs.yml
├── RELEASING.md
├── README.md
├── SECURITY.md
├── CHANGELOG.md
├── ARCHITECTURE.md
├── LICENSE
└── pom.xml
```

---

# Release History

| Version | Highlights |
|---------|------------|
| 0.1 | Plugin skeleton, README/LICENSE, SNAPSHOT dependency and large file checks |
| 0.2 | Merge conflict, hardcoded secret, sensitive file and `.gitignore` checks |
| 0.3 | Interface-based validator pipeline, `Finding` and `Severity` model, configuration |
| 0.4 | `System.out`, TODO, Java version and dependency pinning validators, JSON report |
| 0.5 | Rule IDs and locations, SARIF, duplicate dependency, plugin version and commit validators, entropy detection, multi-module support, tests and CI |
| 0.6 | Custom rules, license, vulnerability and SBOM checks, baseline mode, policy profiles |
| 0.7 | Checks for hidden characters, AI agent files, secrets in the history and database migrations, waivers, baseline by line, more secret types |

See [CHANGELOG.md](CHANGELOG.md) for details.

---

# Roadmap

* Organization-wide policy packs
* License and vulnerability checks for transitive dependencies
* Release artifact governance
* Per-rule severity overrides
* A Gradle port

---

# Long-Term Vision

HygieneMojo aims to become a lightweight, extensible project-quality validation tool for Maven ecosystems.

The focus is on helping teams maintain consistent project standards, improve release readiness, and automate repository hygiene checks as part of the build process.
