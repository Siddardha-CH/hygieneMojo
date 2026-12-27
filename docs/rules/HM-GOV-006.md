# HM-GOV-006: Old version in the README

**Severity:** WARNING · **Default:** on · **Validator:** `ReadmeVersionValidator`

The README shows an older version of the project than the newest release tag in git.

## Why it matters

Most READMEs show how to add the library to a pom. After a release, this part is easily forgotten, and new users start with an old version, sometimes one with a known vulnerability.

The rule looks for the project's own `groupId` and `artifactId` (also those of its modules that have the same version as the root project; a module with its own version is not compared with the release tags) in the README, in a `<dependency>` or `<plugin>` block and in the short form `group:artifact:version`, and compares the version next to them with the newest release tag. Tags with and without a `v` in front count, but a tag needs at least `major.minor` (`v1` and dates such as `20240101` don't count), pre-releases such as `1.0.0-rc1` don't, and only tags that belong to the current branch count. A README with a newer version than the newest tag is fine, because it is often changed right before a release. Versions of other libraries are never reported.

It only sees tags that are in the clone. In CI, `actions/checkout` needs `fetch-depth: 0` for that. Without tags, the rule stays silent.

## Reported

With the release tag `v0.8.0` on the current branch, `README.md`:

```xml
<dependency>
    <groupId>com.example</groupId>
    <artifactId>shop</artifactId>
    <version>0.7.3</version>
</dependency>
```

### In the short form

With the release tag `v0.8.0` on the current branch, `README.md`:

```markdown
Run it with `mvn com.example:shop:0.7.3:check`.
```

## Not reported

With the release tag `v0.8.0` on the current branch, `README.md`:

```xml
<dependency>
    <groupId>com.example</groupId>
    <artifactId>shop</artifactId>
    <version>0.8.0</version>
</dependency>
```

### A version of another library

`README.md`:

```markdown
We build on `org.other:library:0.1.0`.
```

## How to fix it

Show the newest release in the README, or a placeholder such as `${project.version}` that you replace when you publish the page. An old version that is there on purpose, for example in a migration note, needs a waiver.

## Accept a finding or turn the rule off

To accept one finding until a date, add a [waiver](../existing-projects.md#waivers) with `"ruleId": "HM-GOV-006"`. To turn the rule off, use `-Dhygiene.disabledRules=HM-GOV-006` or `<disabledRules>` in the [pom](../configuration.md).
