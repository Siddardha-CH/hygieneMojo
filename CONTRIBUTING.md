# Contributing

Contributions of all sizes are welcome: bug reports, false-positive reports, new rules, docs fixes.

You usually get an answer within a week, on issues and on pull requests. If you don't, write a short comment as a reminder.

## Reporting bugs and false positives

[Open an issue](https://github.com/HygieneLabs/hygieneMojo/issues/new/choose) and pick the matching form. Include:

- the rule ID (for example `HM-SEC-002`) and the message you got;
- a minimal snippet or pom that reproduces it, **with any real secrets removed**;
- your Maven version (`mvn -v`) and Java version.

[Issue #17](https://github.com/HygieneLabs/hygieneMojo/issues/17) is an example of a good report, and open for a first contribution.

Ideas for new checks are welcome as issues too. Describe the failure pattern you want to catch and why it should break (or warn in) a build.

## Taking an issue

Issues with the label `good first issue` or `help wanted` are free to take. Write a comment with only this word in it:

| Comment | What happens |
|---------|--------------|
| `take` | the issue is assigned to you |
| `untake` | you give it back, so that somebody else can take it |

If you ask for an issue in your own words, our helper bot answers with these steps. It assigns nobody until you write `take`.

You can have three open issues at a time, so that others find something too. An issue counts until your pull request for it is merged, even if that solves only a part of it, or until you give it back.

If there is no pull request and no news for two weeks, the helper bot asks whether you are still working on it. A short answer is enough. Without one, the issue becomes free again a week later.

All other issues, for example those with `needs decision`, need an approach first. Describe in a comment how you would solve it. Once a maintainer has approved the approach, the issue is assigned to you and you can start.

### Keep it fair

The issues are for everybody who wants to contribute, so please:

- Take an issue only when you plan to start on it in the next few days.
- Don't ask for more than three. A fourth `take` doesn't reserve the issue, and neither does an approach that you post there.
- Don't post comments on many issues in a row, by hand or with a script.

This is about reserving, not about contributing a lot. If you finish your issues quickly, take the next ones as soon as you like.

When somebody doesn't follow this, we do the following:

1. **A warning.** After four refused `take` in a week, the helper bot writes one and gives you no new issues for 7 days. The ones you have stay yours. We may hide the extra comments.
2. **A block for a week**, if it goes on. A maintainer decides this, not the bot. GitHub then removes you from the issues you had.
3. **A block without an end**, if it happens again after that.

Harassment, harmful code and advertising lead to a block right away, see the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

The quickest way is [GitHub Codespaces](https://codespaces.new/HygieneLabs/hygieneMojo): an editor in your browser with everything installed. With your first commit, GitHub creates the fork for you. A personal account has free hours for it each month.

On your own machine, you only need JDK 17 or newer. `./mvnw` downloads the right Maven version at the first start. On Windows, use `mvnw.cmd` instead.

```bash
git clone https://github.com/HygieneLabs/hygieneMojo.git
cd hygieneMojo
./mvnw verify
```

`./mvnw verify` runs the unit tests, the integration tests in `src/it` (real Maven builds of fixture projects), and writes a coverage report to `target/site/jacoco/index.html`.

To try your local build on another project, use the version from `pom.xml`:

```bash
./mvnw install -DskipTests
cd ../some-other-project
mvn io.github.hygienelabs:hygiene-maven-plugin:0.8.0:check
```

### Running a single test

Running `./mvnw verify` executes every unit test and integration build. To run only one unit test or one integration build while working on a rule:

```bash
# one test class, or one test
./mvnw test -Dtest=GitignoreValidatorTest
./mvnw test -Dtest=HardcodedSecretValidatorTest#passwordAssignmentIsError

# one integration build
./mvnw verify -DskipTests -Djacoco.skip=true -Dinvoker.test=dirty-project
./mvnw verify -DskipTests -Djacoco.skip=true -Dinvoker.test=custom-rule,custom-rule-project
```

`-Djacoco.skip=true` avoids failing the coverage check when unit tests are skipped, and `custom-rule-project` needs `custom-rule` first so its jar is installed before the project runs. Each integration build writes its log to `target/it/<project>/build.log`.

### Fuzzing

The code that reads files of other people also gets random input, with [Jazzer](https://github.com/CodeIntelligenceTesting/jazzer). The workflow **Fuzzing** does this on `main`, so you only need it when you change a parser or one of the tests in `src/fuzz`. Jazzer searches with one test at a time:

```bash
JAZZER_FUZZ=1 ./mvnw -P fuzz test -Dtest='ScannerFuzzTest#readsAnyGitignore'
```

When it finds something, it saves the input below `src/test/resources` and repeats it in each run without `JAZZER_FUZZ`. Fix the problem, write a normal unit test for it, and delete the saved input.

## A first change without Java

Each rule has a page with examples, and our tests run every one of them. A new example helps the people who use the rule, and sometimes it finds a bug.

1. Open the page of a rule on the [website](https://hygienelabs.github.io/hygieneMojo/rules/) and press the pencil. GitHub creates the fork and the branch for you.
2. Go to the end of "Reported" or "Not reported" and add your example with a heading of its own:

   ````markdown
   ### In a Dockerfile

   `Dockerfile`:

   ```dockerfile
   FROM eclipse-temurin:21
   ENV DB_PASSWORD=hunter2hunter2
   ```
   ````

3. Write a commit message such as `docs: add a Dockerfile example to HM-SEC-001` and open the pull request.

Only use made-up values. If the test says that the plugin does something else than you expected, tell us in the pull request. That may be a bug.

## Adding a validator

[ARCHITECTURE.md](ARCHITECTURE.md) explains the design, with a step-by-step checklist. In short:

1. Implement `HygieneValidator` in the `validator` package and give every finding a rule ID and, where possible, a file location.
2. Register it in `HygieneMojo.buildValidators()` and add its rule to the catalog in `SarifReportWriter`.
3. Add a unit test next to the existing `*ValidatorTest` classes.
4. Add the rule to the tables in [docs/rules.md](docs/rules.md) and ARCHITECTURE.md, and write its page in [docs/rules](docs/rules). The tests run the examples on it. A new area also gets a line under "What it checks" in [README.md](README.md).

## Pull requests

[Pull request #18](https://github.com/HygieneLabs/hygieneMojo/pull/18) shows the format. It is only an example and stays unmerged.

- Branch from `main` and open a PR. Direct pushes to `main` are blocked.
- AI tools are welcome, see [AI_POLICY.md](AI_POLICY.md).
- Keep PRs focused on one change, and include tests for any behaviour change.
- You can have three open pull requests at a time, drafts included. GitHub accepts the next one when one of them is merged or closed.
- `./mvnw verify` must pass. It also fails on compiler warnings and when line coverage drops below 90%.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org) (`feat:`, `fix:`, `docs:`, `test:`...). Leave out lines that promote a tool, such as "Made by X", in the description too.
- For user-facing changes, add a small file to [changelog.d](changelog.d/README.md), for example `123.fixed.md`. Don't edit CHANGELOG.md, otherwise pull requests conflict with each other.
- Only comment where the reason isn't obvious from the code.

## Checks on a pull request

CI runs on every pull request, whatever branch it targets. The helper bot also keeps one comment on your pull request that says what happens next, for example how to solve a conflict or how to run a failed check on your machine. When it says "Our turn", there is nothing to do for you.

All of these have to pass:

| Check | What it does | Run it locally |
|-------|--------------|----------------|
| Build | unit tests, integration builds and the coverage minimum on JDK 17, 21 and 25, and on Windows | `./mvnw verify` |
| Integration builds | the plugin works on Maven 3.6.3, the oldest supported version | `./mvnw verify -Dinvoker.mavenHome=<path to Maven 3.6.3>` |
| Self-check | runs the plugin you changed against this repository | `./mvnw install`, then the `check` goal as above |
| Release build | builds the source and javadoc jars and the SBOM twice, so broken javadoc or a build that isn't reproducible fails here and not during a release | `./mvnw -P release package` |
| Fuzz tests | the tests in `src/fuzz` still work, each one runs only once | `./mvnw -P fuzz test` |
| Commit messages | every commit follows Conventional Commits | `git log --oneline` |
| Changelog | the entry is in `changelog.d` and has the right name | `python3 .github/scripts/changelog.py check` |
| Workflows | the files in `.github/workflows` have no known security mistakes | `uvx zizmor --offline .github` |
| Docs | the spelling, the links between the pages and the website | `uvx typos` and `uvx zensical build --strict` |
| Dependency review | the PR adds no dependency with a known high or critical vulnerability | |

To see the website while you write, run `uvx zensical serve`. `uvx` belongs to [uv](https://docs.astral.sh/uv/).

CodeQL also scans the code and the workflows for security problems.

When you change the plugin itself, **Real projects** runs it on some well-known projects and shows which findings appear or disappear. Open the summary of the job to see them. A difference doesn't fail the check, but please say in the pull request why it is right. It also measures the time and warns when the plugin gets much slower.

A pull request that waits for changes from you gets a reminder after two weeks without news. It is closed 30 days later and can be reopened at any time.

By taking part you agree to follow the [code of conduct](CODE_OF_CONDUCT.md).
