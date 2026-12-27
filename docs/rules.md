# Rules

Every finding has a rule ID that never changes. Each rule has a page with an example, the reason, and how to fix it. Use the ID to [turn a rule off](configuration.md), to [waive a finding](existing-projects.md#waivers), or to find it in [GitHub Code Scanning](ci.md). Rules marked as opt-in are off by default.

## All rules

| Rule ID | Validator | Default severity | What it checks |
|---------|-----------|------------------|----------------|
| [`HM-AI-001`](rules/HM-AI-001.md) | AgentConfigValidator | WARNING | MCP servers have a fixed version |
| [`HM-AI-002`](rules/HM-AI-002.md) | AgentConfigValidator | ERROR | no credentials in the MCP configuration |
| [`HM-AI-003`](rules/HM-AI-003.md) | AgentConfigValidator | WARNING | an AI agent may not run every shell command, or every project MCP server, without asking |
| [`HM-AI-004`](rules/HM-AI-004.md) | AgentConfigValidator | INFO | AI agent files don't point to one developer's home directory |
| [`HM-SRC-004`](rules/HM-SRC-004.md) | HiddenCharacterValidator | ERROR / WARNING | no invisible characters: changed text direction ([Trojan Source](https://arxiv.org/abs/2111.00169)), text disguised as emoji parts, zero-width spaces, also in file names |
| [`HM-SEC-001`](rules/HM-SEC-001.md) | HardcodedSecretValidator | ERROR | passwords, API keys, private keys, and tokens of AWS, GitHub, GitLab, Slack, Stripe, npm and AI providers |
| [`HM-SEC-002`](rules/HM-SEC-002.md) | HardcodedSecretValidator | WARNING | high-entropy assigned values that look like secrets |
| [`HM-SEC-003`](rules/HM-SEC-003.md) | SensitiveFileValidator | ERROR | `.env`, SSH keys, keystores, `*.pem` and similar files are not committed and are excluded by `.gitignore` |
| [`HM-SEC-004`](rules/HM-SEC-004.md) | CommitHistoryValidator | ERROR | no commit of this branch added a secret that was removed later (opt-in) |
| [`HM-VLN-001`](rules/HM-VLN-001.md) | VulnerabilityCheckValidator | ERROR / WARNING | no known vulnerabilities, ERROR for critical, high and malicious packages (opt-in) |
| [`HM-VLN-002`](rules/HM-VLN-002.md) | VulnerabilityCheckValidator | INFO | the vulnerability database could not be queried (opt-in) |
| [`HM-LIC-001`](rules/HM-LIC-001.md) | LicenseComplianceValidator | WARNING | dependencies declare a license (opt-in) |
| [`HM-LIC-002`](rules/HM-LIC-002.md) | LicenseComplianceValidator | ERROR | no dependency is available only under a denied license (opt-in) |
| [`HM-LIC-003`](rules/HM-LIC-003.md) | LicenseComplianceValidator | WARNING | licenses are recognized and in the allowed list (opt-in) |
| [`HM-GOV-004`](rules/HM-GOV-004.md) | SbomExistenceValidator | WARNING | the build output contains an SBOM (opt-in) |
| [`HM-GOV-005`](rules/HM-GOV-005.md) | SbomExistenceValidator | WARNING | the SBOM is readable and lists components (opt-in) |
| [`HM-DEP-001`](rules/HM-DEP-001.md) | SnapshotDependencyValidator | ERROR / WARNING | no `-SNAPSHOT` dependencies, plugins or parents, except modules of the same build. WARNING when a managed dependency is not used |
| [`HM-DEP-002`](rules/HM-DEP-002.md) | DependencyVersionPinningValidator | ERROR / WARNING | no version ranges like `[1.0,2.0)`, no `LATEST` or `RELEASE`. WARNING when a managed dependency is not used |
| [`HM-DEP-003`](rules/HM-DEP-003.md) | DependencyVersionPinningValidator | WARNING | test libraries (JUnit, Mockito, AssertJ...) are not in compile scope |
| [`HM-DEP-004`](rules/HM-DEP-004.md) | DuplicateDependencyValidator | WARNING | no dependency is declared twice in `<dependencies>` or `<dependencyManagement>` |
| [`HM-DEP-005`](rules/HM-DEP-005.md) | PluginVersionPinningValidator | WARNING / INFO | build plugins declare a version (INFO when Maven itself supplies it) |
| [`HM-DB-001`](rules/HM-DB-001.md) | MigrationValidator | ERROR | Flyway migrations are not edited or deleted after they were merged (opt-in) |
| [`HM-DB-002`](rules/HM-DB-002.md) | MigrationValidator | ERROR | no two migrations have the same version (opt-in) |
| [`HM-DB-003`](rules/HM-DB-003.md) | MigrationValidator | WARNING | a new migration has a higher version than the merged ones (opt-in) |
| [`HM-SRC-001`](rules/HM-SRC-001.md) | MergeConflictValidator | ERROR | no unresolved `<<<<<<<` / `>>>>>>>` conflict blocks |
| [`HM-SRC-002`](rules/HM-SRC-002.md) | SystemOutValidator | WARNING | no `System.out` / `System.err` / `printStackTrace()` in main sources (opt-in) |
| [`HM-SRC-003`](rules/HM-SRC-003.md) | TodoCommentValidator | INFO / WARNING | TODO/FIXME/HACK count, WARNING above `todoThreshold` (opt-in) |
| [`HM-BLD-001`](rules/HM-BLD-001.md) | JavaVersionConsistencyValidator | WARNING / INFO | `maven.compiler.source/target/release` and `java.version` agree (INFO when none of them is set) |
| [`HM-BLD-002`](rules/HM-BLD-002.md) | LargeFileValidator | WARNING | no files above `maxFileSizeMb` |
| [`HM-SCM-001`](rules/HM-SCM-001.md) | ConventionalCommitValidator | WARNING | recent commits follow [Conventional Commits](https://www.conventionalcommits.org) (opt-in) |
| [`HM-GOV-001`](rules/HM-GOV-001.md) | FileExistenceValidator | WARNING | a README exists in the project root |
| [`HM-GOV-002`](rules/HM-GOV-002.md) | FileExistenceValidator | WARNING | a LICENSE exists in the project root |
| [`HM-GOV-003`](rules/HM-GOV-003.md) | GitignoreValidator | WARNING / INFO | `.gitignore` exists and covers build output, IDE files, `.env`, keys |
| [`HM-GOV-006`](rules/HM-GOV-006.md) | ReadmeVersionValidator | WARNING | the README does not show an older version of the project than the newest release tag |

## AI agent and MCP security

Files such as `AGENTS.md`, `CLAUDE.md`, `.cursor/rules` and `.mcp.json` are part of the attack surface: they tell AI coding agents what to do, and which programs to start on every developer's machine. They are checked by default:

| Rule ID | Threat | What is reported |
|---------|--------|------------------|
| [`HM-SRC-004`](rules/HM-SRC-004.md) | hidden prompt injection | Characters that a model reads and a reviewer can't see. In agent files, characters that change the text direction are an ERROR, as in code |
| [`HM-AI-001`](rules/HM-AI-001.md) | remote code drift | MCP servers without a fixed version. `npx -y some-mcp` downloads the newest version at every start, `some-mcp@1.2.3` doesn't. `uvx`, `pipx`, `bunx`, `pnpm dlx`, `yarn dlx`, `docker run` and `podman run` are checked too |
| [`HM-AI-002`](rules/HM-AI-002.md) | credential exposure | Credentials in `env`, `headers` or `args` of a server. Use a variable such as `${API_KEY}` |
| [`HM-AI-003`](rules/HM-AI-003.md) | excessive permissions | `"allow": ["Bash"]` in the Claude Code settings of the repository. It lets the agent run any command without asking, for everyone who works on the project. `"enableAllProjectMcpServers": true` does the same for every MCP server in the repository |
| [`HM-AI-004`](rules/HM-AI-004.md) | machine-specific configuration | Paths into the home directory of one developer |

How often each rule was right in seven well-known projects is in [How accurate the rules are](accuracy.md).

## How the checks decide

- **Secrets are never printed.** Findings report the file and line only. If one of them is real, rotate that credential. Deleting the line is not enough, because the secret stays in the Git history.
- **Files that git ignores are not scanned for secrets.** They can't leak through the repository. A `.env` that is ignored correctly is fine.
- **Symbolic links are not followed.** Git stores only the link. A file behind it is checked where it really is, if that is part of the project.
- **Test code is treated differently.** `src/test` is skipped by the secret, sensitive-file, console-output and TODO checks, because fixtures legitimately contain fake credentials, test certificates and debug output. The secret check also skips the test files of JavaScript, Go and Python (`*.test.ts`, `__tests__`, `*_test.go`, `test_*.py`).
- **Secret detection has two passes.** Regex patterns catch known credential shapes and fail the build. Values that slip past the regexes are checked for Shannon entropy and reported as WARNING, because entropy is probabilistic. Values that are placeholders (`${DB_PASS}`, `changeme`, `System.getenv(...)`), comments, character-set constants, npm lockfiles, checksums and pinned commits or image digests are ignored.
- **In code, only string literals count as secrets.** `password = request.getParameter("p")` is fine, `password = "hunter2"` is not. A literal that only names a setting, such as `PASSWORD = "db.password"`, is ignored too. PowerShell scripts, Jenkinsfiles and SQL files count as code. Config files, shell scripts, batch files, Makefiles, Dockerfiles and `.mvn` are checked for any value. In minified and bundled scripts only provider tokens are recognized. In JSON files and scripts, a word with a capital at the start is taken for a label, such as `"password": "Passwort"` in a translation file.
- **Git decides what is ignored.** A `.env` that is already committed is reported even when `.gitignore` lists it, because `.gitignore` has no effect on tracked files. Without git, the root `.gitignore` is read directly.
- **Duplicate and plugin-version checks read your actual `pom.xml`.** Maven's effective model already hides both problems, so these checks look at what you wrote.

## When a rule can start to fail your build

An update of the plugin should not break a build that was fine the day before:

- **A new rule starts carefully.** In its first release it is off by default, or at most a WARNING. It becomes an ERROR in the next minor version at the earliest, after we have seen what it finds in [real projects](accuracy.md).
- **A stricter rule is announced.** When a rule finds more than before, or gets a higher severity, the [changelog](https://github.com/HygieneLabs/hygieneMojo/blob/main/CHANGELOG.md) says so under "Changed". This happens only in a minor or major version, such as 0.9.0.
- **A bug fix can find more.** If a rule missed something that it promised to find, the fix can come in a patch version, such as 0.8.1. The changelog says so too.
- **IDs stay.** A rule keeps its ID and its meaning. When a rule is removed, its ID is not used again, and one that is left in `disabledRules` doesn't stop the build.

If you want no surprises at all, keep the version of the plugin fixed and update it in a pull request of its own.
