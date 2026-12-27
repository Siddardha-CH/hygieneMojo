<h1>
  <a href="https://hygienelabs.github.io/hygieneMojo/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
      <img alt="HygieneMojo" src="docs/images/logo-light.svg" width="400">
    </picture>
  </a>
</h1>

[![Website](https://img.shields.io/badge/Website-hygienelabs.github.io-ff5675)](https://hygienelabs.github.io/hygieneMojo/)
[![CI](https://github.com/HygieneLabs/hygieneMojo/actions/workflows/ci.yml/badge.svg)](https://github.com/HygieneLabs/hygieneMojo/actions/workflows/ci.yml)
[![Maven Central](https://img.shields.io/maven-central/v/io.github.hygienelabs/hygiene-maven-plugin)](https://central.sonatype.com/artifact/io.github.hygienelabs/hygiene-maven-plugin)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/HygieneLabs/hygieneMojo/badge)](https://scorecard.dev/viewer/?uri=github.com/HygieneLabs/hygieneMojo)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](#contributing)

**Policy-as-code for AI agent configuration, software supply chain and Git history, enforced at build time in Maven.**

HygieneMojo is an open-source Maven plugin that statically analyzes the repository itself: the MCP servers, agent instructions, dependency metadata, commits and migrations that compilers, linters and SAST tools don't look at.

**[Website](https://hygienelabs.github.io/hygieneMojo/)** · [Quick start](#quick-start) · [Rules](docs/rules.md) · [Configuration](docs/configuration.md) · [Contributing](#contributing) · [AI policy](#ai-policy)

[![Files fly through a glowing gate. Two of them are stopped, a hidden AI instruction and a leaked password. After the fix, they pass](docs/images/demo.svg)](https://hygienelabs.github.io/hygieneMojo/)

## Features

- **AI agent and MCP security:** MCP servers without a pinned version, credentials in MCP configurations, unrestricted shell permissions, and hidden prompt injection (ASCII smuggling, bidirectional overrides) in `AGENTS.md`, `CLAUDE.md`, Cursor rules and Copilot instructions
- **Software supply chain:** known vulnerabilities and malicious packages from [OSV.dev](https://osv.dev), SPDX license policies, SBOM validation, SNAPSHOT versions, version ranges and unpinned plugins
- **Secret detection:** provider token signatures, context-aware patterns and Shannon entropy analysis, also for secrets that a later commit removed. Values are never printed
- **Source and history integrity:** [Trojan Source](https://arxiv.org/abs/2111.00169) characters, unresolved merge conflicts, edited Flyway migrations, Conventional Commits
- **Built for existing codebases:** differential baselines, expiring waivers, policy profiles and a rule SPI
- **Self-contained:** no runtime dependencies, no account, and no network calls unless you turn on the vulnerability check

## Quick start

Requires **Java 17+** and **Maven 3.6.3+**. Add the plugin to your `pom.xml`:

```xml
<build>
    <plugins>
        <plugin>
            <groupId>io.github.hygienelabs</groupId>
            <artifactId>hygiene-maven-plugin</artifactId>
            <version>0.8.0</version>
            <executions>
                <execution>
                    <goals>
                        <goal>check</goal>
                    </goals>
                </execution>
            </executions>
        </plugin>
    </plugins>
</build>
```

Up to 0.7.3 the groupId was `io.github.abhinandanjoshii`. The settings, the rule IDs and `mvn hygiene:check` are still the same, only [custom rules](docs/custom-rules.md#rules-built-before-080) have to be built again.

`check` binds to the `validate` phase, so it runs first in every `mvn verify`, `mvn package` or `mvn install`. To run it alone, use `mvn hygiene:check`.

You can also try it on any project without touching the pom:

```bash
mvn io.github.hygienelabs:hygiene-maven-plugin:0.8.0:check
```

Example output:

```text
[INFO]   HygieneMojo Report
[INFO] ──────────────────────────────────────────
[ERROR]   [HM-SRC-004 HiddenCharacterValidator] Hidden characters at AGENTS.md:3 — U+202E RIGHT-TO-LEFT OVERRIDE. They don't show up in a review, so the line may not say what it seems to say.
[WARNING]   [HM-AI-001 AgentConfigValidator] MCP server 'postgres' in .mcp.json runs @example/postgres-mcp without a fixed version — every start can download different code. Name an exact version.
[INFO] ──────────────────────────────────────────
[INFO]   Summary: 1 error(s)  1 warning(s)  0 info(s)
[INFO] ──────────────────────────────────────────
```

ERROR findings fail the build by default. WARNING findings are only reported, unless you set `failOnWarning`.

![mvn verify runs all checks, filters the findings, writes the reports, and then continues or fails the build](docs/images/how-it-works.svg)

All checks run before the build result is decided, so one run shows every problem. The reports are written even when the build fails. [ARCHITECTURE.md](ARCHITECTURE.md) describes the design.

## What it checks

| Area | Rules | What is reported | Default |
|------|-------|------------------|---------|
| AI agents and MCP | `HM-AI-001` to `004` | unpinned MCP servers, credentials, unrestricted shell access, paths of one developer's machine | on |
| Hidden characters | `HM-SRC-004` | prompt injection and Trojan Source | on |
| Secrets and sensitive files | `HM-SEC-001` to `003` | passwords, API keys, tokens, private keys, `.env` files | on |
| Dependencies and plugins | `HM-DEP-001` to `005` | SNAPSHOTs, version ranges, duplicates, wrong test scope, unpinned plugins | on |
| Repository and build | `HM-GOV-001` to `003`, `HM-GOV-006`, `HM-BLD-*`, `HM-SRC-001` | missing README, LICENSE or `.gitignore` patterns, a README that shows an old version, large files, Java version mismatch, merge conflicts | on |
| Secrets in the history | `HM-SEC-004` | secrets that a later commit removed | `scanCommitHistory` |
| Vulnerabilities | `HM-VLN-*` | known vulnerabilities and malicious packages | `checkVulnerabilities` |
| Licenses | `HM-LIC-*` | denied, unknown or missing licenses | `validateLicenses` |
| SBOM | `HM-GOV-004`, `005` | missing, unreadable or empty SBOM | `validateSbom` |
| Database migrations | `HM-DB-*` | edited or colliding Flyway migrations | `checkMigrations` |
| Commit messages | `HM-SCM-001` | commits that don't follow Conventional Commits | `validateCommits` |
| Console output and TODOs | `HM-SRC-002`, `003` | `System.out` in main sources, too many TODO comments | `checkSystemOut`, `checkTodos` |

The last column says whether the check is on by default, or which setting turns it on. [docs/rules.md](docs/rules.md) lists every rule with its severity and explains how the checks decide.

## Configuration

Settings go in the pom or on the command line as `-Dhygiene.<name>`:

```xml
<configuration>
    <failOnWarning>true</failOnWarning>
    <validateLicenses>true</validateLicenses>
    <disabledRules>
        <rule>HM-GOV-003</rule>
    </disabledRules>
</configuration>
```

```bash
mvn verify -Dhygiene.checkVulnerabilities=true -Dhygiene.profile=STRICT
```

[docs/configuration.md](docs/configuration.md) has all settings and policy profiles.

## Adopting it on an existing project

Baseline mode reports only findings in code you changed, so an old project doesn't have to be cleaned up first:

```bash
mvn verify -Dhygiene.baseline=true -Dhygiene.baselineBranch=main
```

A [waiver](docs/existing-projects.md#waivers) accepts a single finding until a date.

## GitHub Action

From 0.9.0 on, the checks also run without a change in the pom, and the findings show up in GitHub Code Scanning:

```yaml
- uses: HygieneLabs/hygieneMojo@v0.9.0
  with:
    code-scanning: true
```

[docs/ci.md](docs/ci.md#github-action) has the whole workflow and all inputs.

## Badge

![checked with HygieneMojo](docs/images/badge.svg)

If your project uses HygieneMojo, you can show it in your README:

```markdown
[![checked with HygieneMojo](https://hygienelabs.github.io/hygieneMojo/images/badge.svg)](https://hygienelabs.github.io/hygieneMojo/)
```

## Documentation

The [website](https://hygienelabs.github.io/hygieneMojo/) has all pages, with a search and a menu for the rules. The same pages are here in the repository:

| Page | Content |
|------|---------|
| [Rules](docs/rules.md) | all rules, with an example and the fix for each one |
| [Accuracy](docs/accuracy.md) | how often the rules were right in seven well-known projects |
| [Configuration](docs/configuration.md) | all settings and the policy profiles |
| [Supply chain checks](docs/supply-chain.md) | licenses, vulnerabilities, SBOM and the right phase |
| [Existing projects](docs/existing-projects.md) | baseline mode and waivers |
| [Reports and CI](docs/ci.md) | SARIF, GitHub Code Scanning, the GitHub Action, pull request checks, multi-module builds |
| [Custom rules](docs/custom-rules.md) | write your own rule in Java |
| [Architecture](ARCHITECTURE.md) | the design of the plugin |
| [Decisions](docs/decisions/index.md) | why some things are the way they are |
| [Changelog](CHANGELOG.md) | what changed in each release |

## Contributing

Contributions of all sizes are welcome: bug reports, false-positive reports, new rules and documentation. [CONTRIBUTING.md](CONTRIBUTING.md) covers the setup and the checks a pull request has to pass. You can also work in your browser with [GitHub Codespaces](https://codespaces.new/HygieneLabs/hygieneMojo), without installing anything.

- To start right away, pick a [free issue](https://github.com/HygieneLabs/hygieneMojo/issues?q=is%3Aissue+is%3Aopen+no%3Aassignee+label%3A%22good+first+issue%22%2C%22help+wanted%22) and comment `take`. It is assigned to you automatically.
- For any other issue, propose your approach in a comment first. Once a maintainer has approved it, the issue is assigned to you.
- You can have three open issues and three open pull requests at a time, so that others find something too.
- You don't need Java for a first change: [add an example to the page of a rule](CONTRIBUTING.md#a-first-change-without-java).

> [!CAUTION]
> **Please don't claim issues in bulk.** A fourth `take` doesn't reserve the issue. Asking for many issues in a row, or posting comments with a script, leads to a warning, and to a block if it goes on. See [Keep it fair](CONTRIBUTING.md#keep-it-fair).

Everyone who takes part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

### Contributors

Thank you to everyone whose work is in HygieneMojo. The [contributors page](https://hygienelabs.github.io/hygieneMojo/contributors/) shows who they are, and after your first merged pull request you are on it too. You also get a [badge](https://hygienelabs.github.io/hygieneMojo/contributors/#your-badge) for your GitHub profile.

[![The pictures of the maintainer and the contributors](https://hygienelabs.github.io/hygieneMojo/images/contributors.svg)](https://hygienelabs.github.io/hygieneMojo/contributors/)

## AI policy

Contributions made with AI tools are welcome, and you don't have to disclose that you used one. The same standards apply to every contribution: you have read the change, you have seen it work, and you can answer questions about it. The full policy is in [AI_POLICY.md](AI_POLICY.md).

## Security

Please **don't open a public issue** for a security problem in HygieneMojo. Report it privately through [GitHub's vulnerability reporting](https://github.com/HygieneLabs/hygieneMojo/security/advisories/new), as described in [SECURITY.md](SECURITY.md).

Releases after 0.7.2 can be [verified](RELEASING.md#check-a-release): the build is reproducible, and the release workflow signs which commit the jars come from.

## Roadmap

- Organization-wide policy packs
- License and vulnerability checks for transitive dependencies
- Release artifact governance
- Per-rule severity overrides
- A Gradle port

## License

[MIT](LICENSE) © Abhinandan Joshi
