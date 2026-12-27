package io.github.hygienelabs.hygiene;

import io.github.hygienelabs.hygiene.model.Finding;
import io.github.hygienelabs.hygiene.model.FindingLocation;
import io.github.hygienelabs.hygiene.model.HygieneConfiguration;
import io.github.hygienelabs.hygiene.model.Severity;
import io.github.hygienelabs.hygiene.model.ValidationContext;
import io.github.hygienelabs.hygiene.spi.MarkerRule;
import io.github.hygienelabs.hygiene.validator.ValidationScope;
import org.apache.maven.model.Plugin;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.plugin.MojoFailureException;
import org.apache.maven.plugin.logging.SystemStreamLog;
import org.apache.maven.project.MavenProject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.Field;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static io.github.hygienelabs.hygiene.TestProjects.dependency;
import static io.github.hygienelabs.hygiene.TestProjects.link;
import static io.github.hygienelabs.hygiene.TestProjects.project;
import static io.github.hygienelabs.hygiene.TestProjects.write;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class HygieneMojoTest {

    static final String GITIGNORE = String.join("\n",
            "target/", ".env", "*.class", "*.log", "*.iml", ".idea/", "*.pem", "application-local.properties");

    @TempDir
    Path root;

    private HygieneMojo mojo;
    private MavenProject project;

    @BeforeEach
    void setUp() throws Exception {
        project = project(root);
        project.getProperties().setProperty("maven.compiler.release", "17");
        mojo = TestMojo.create(project, root);
    }

    private void set(String name, Object value) throws Exception {
        TestMojo.set(mojo, name, value);
    }

    private void cleanProject() throws Exception {
        write(root, "README.md", "# demo");
        write(root, "LICENSE", "MIT");
        write(root, ".gitignore", GITIGNORE);
    }

    @Test
    void cleanProjectPassesAndWritesReport() throws Exception {
        cleanProject();

        assertThatCode(mojo::execute).doesNotThrowAnyException();

        String json = Files.readString(root.resolve("target/hygiene-report.json"));
        assertThat(json).contains("\"passed\": true", "\"errors\": 0");
    }

    @Test
    void errorFindingFailsBuild() throws Exception {
        cleanProject();
        project.getModel().addDependency(dependency("com.example", "lib", "1.0-SNAPSHOT"));

        assertThatThrownBy(mojo::execute).isInstanceOf(MojoFailureException.class)
                .hasMessageContaining("ERROR-level");
        assertThat(Files.readString(root.resolve("target/hygiene-report.json")))
                .contains("\"ruleId\": \"HM-DEP-001\"");
    }

    @Test
    void errorsAreToleratedWhenFailOnErrorIsOff() throws Exception {
        cleanProject();
        project.getModel().addDependency(dependency("com.example", "lib", "1.0-SNAPSHOT"));
        set("failOnError", false);

        assertThatCode(mojo::execute).doesNotThrowAnyException();
    }

    @Test
    void warningFailsBuildOnlyWithFailOnWarning() throws Exception {
        write(root, "README.md", "# demo");
        write(root, ".gitignore", GITIGNORE);

        assertThatCode(mojo::execute).doesNotThrowAnyException();

        set("failOnWarning", true);
        assertThatThrownBy(mojo::execute).hasMessageContaining("WARNING-level");
    }

    @Test
    void jsonReportSaysNotPassedWhenFailOnWarningFailsTheBuild() throws Exception {
        write(root, "README.md", "# demo");
        write(root, ".gitignore", GITIGNORE);
        set("failOnWarning", true);

        assertThatThrownBy(mojo::execute).hasMessageContaining("WARNING-level");

        assertThat(Files.readString(root.resolve("target/hygiene-report.json")))
                .contains("\"passed\": false")
                .doesNotContain("\"passed\": true");
    }

    @Test
    void skipDoesNothing() throws Exception {
        set("skip", true);
        project.getModel().addDependency(dependency("com.example", "lib", "1.0-SNAPSHOT"));

        assertThatCode(mojo::execute).doesNotThrowAnyException();
        assertThat(root.resolve("target/hygiene-report.json")).doesNotExist();
    }

    @Test
    void reportCanBeDisabled() throws Exception {
        cleanProject();
        set("generateReport", false);

        mojo.execute();

        assertThat(root.resolve("target/hygiene-report.json")).doesNotExist();
    }

    @Test
    void allValidatorsAreRegistered() {
        assertThat(mojo.buildValidators())
                .extracting(v -> v.getClass().getSimpleName())
                .contains("DuplicateDependencyValidator", "PluginVersionPinningValidator",
                        "ConventionalCommitValidator", "HardcodedSecretValidator")
                .hasSize(22)
                .doesNotHaveDuplicates();
    }

    @Test
    void moduleRunsOnlyPerModuleValidators() throws Exception {
        // no README, LICENSE or .gitignore here, a module relies on the reactor root for those
        project.setExecutionRoot(false);
        project.getModel().addDependency(dependency("com.example", "lib", "1.0-SNAPSHOT"));
        write(root, "src/main/java/A.java", "class A { void f() { System.out.println(1); } }");
        set("failOnError", false);

        List<Finding> findings = mojo.runValidators(ValidationContext.builder()
                .project(project)
                .executionRoot(false)
                .build());

        assertThat(findings).extracting(Finding::validatorName)
                .containsExactly("SnapshotDependencyValidator");
    }

    private List<String> captureWarnings() {
        List<String> warnings = new ArrayList<>();
        mojo.setLog(new SystemStreamLog() {
            @Override
            public void warn(CharSequence content) {
                warnings.add(content.toString());
            }
        });
        return warnings;
    }

    private static MavenProject withPlugin(MavenProject p) {
        Plugin plugin = new Plugin();
        plugin.setGroupId("io.github.hygienelabs");
        plugin.setArtifactId("hygiene-maven-plugin");
        p.getBuild().addPlugin(plugin);
        return p;
    }

    private MavenProject module(String name) throws Exception {
        MavenProject module = withPlugin(project(root.resolve(name)));
        module.setExecutionRoot(false);
        return module;
    }

    @Test
    void warnsOnceWhenTheProjectMavenStartedFromIsNotBuilt() throws Exception {
        // mvn -pl app,lib
        MavenProject app = module("app");
        MavenProject lib = module("lib");
        List<String> warnings = captureWarnings();

        set("project", app);
        mojo.warnWhenRepositoryChecksAreSkipped(List.of(app, lib), false);
        set("project", lib);
        mojo.warnWhenRepositoryChecksAreSkipped(List.of(app, lib), false);

        assertThat(warnings).singleElement().asString()
                .contains("repository-wide checks did not run", "not part of it", "-pl");
    }

    @Test
    void aRootWithTheOldGroupIdUsesThePluginToo() throws Exception {
        // maven forwards the old groupId, the pom still has it
        withPlugin(project).getBuildPlugins().forEach(p -> p.setGroupId("io.github.abhinandanjoshii"));
        MavenProject app = module("app");
        List<String> warnings = captureWarnings();

        set("project", app);
        mojo.warnWhenRepositoryChecksAreSkipped(List.of(project, app), false);

        assertThat(warnings).isEmpty();
    }

    @Test
    void namesTheRootWhenItDoesNotUseThePlugin() throws Exception {
        // the root only lists the modules, the plugin is in a parent module
        MavenProject app = module("app");
        List<String> warnings = captureWarnings();

        set("project", app);
        mojo.warnWhenRepositoryChecksAreSkipped(List.of(project, app), false);

        assertThat(warnings).singleElement().asString().contains("demo, the project Maven was started from");
    }

    @Test
    void noWarningWhenTheRootRunsTheChecks() throws Exception {
        MavenProject app = module("app");
        List<String> warnings = captureWarnings();
        withPlugin(project);

        set("project", app);
        mojo.warnWhenRepositoryChecksAreSkipped(List.of(project, app), false);
        set("project", project);
        mojo.warnWhenRepositoryChecksAreSkipped(List.of(project, app), false);

        assertThat(warnings).isEmpty();
    }

    @Test
    void noWarningForAGoalOnTheCommandLine() throws Exception {
        // mvn hygiene:check runs in every project of the build, the root included
        MavenProject app = module("app");
        List<String> warnings = captureWarnings();

        set("project", app);
        mojo.warnWhenRepositoryChecksAreSkipped(List.of(project, app), true);

        assertThat(warnings).isEmpty();
    }

    @Test
    void linksDoNotChangeTheFindings() throws Exception {
        write(root, "src/main/java/A.java", "// TODO later\nclass A { void f() { System.out.println(1); } }\n");
        write(root, "app.properties", "db.password=hunter2hunter2\n");
        write(root, "server.pem", "x\n");
        write(root, "AGENTS.md", "Run /Users/dev/shop/build\u200B.sh\n");
        write(root, "notes.md", "<".repeat(7) + " HEAD\na\n" + "=".repeat(7) + "\nb\n" + ">".repeat(7) + " topic\n");
        Files.write(root.resolve("data.bin"), new byte[1024 * 1024 + 1]);
        HygieneConfiguration cfg = new HygieneConfiguration();
        cfg.setCheckSystemOut(true);
        cfg.setCheckTodos(true);
        ValidationContext context = ValidationContext.builder()
                .project(project)
                .configuration(cfg)
                .maxFileSizeMb(1)
                .build();
        List<Finding> before = mojo.runValidators(context);
        // every check that reads files has found something
        assertThat(before).extracting(Finding::ruleId).contains("HM-SEC-001", "HM-SEC-003", "HM-SRC-001",
                "HM-SRC-002", "HM-SRC-003", "HM-SRC-004", "HM-BLD-002", "HM-AI-004");

        link(root.resolve("docs/project"), root);
        link(root.resolve("docs/copy.properties"), root.resolve("app.properties"));

        assertThat(mojo.runValidators(context)).containsExactlyInAnyOrderElementsOf(before);
    }

    @Test
    void rootOnlyValidatorsAreTheRepoWideOnes() {
        assertThat(mojo.buildValidators())
                .filteredOn(v -> v.scope() == ValidationScope.ROOT_ONLY)
                .extracting(v -> v.getClass().getSimpleName())
                .containsExactlyInAnyOrder("FileExistenceValidator", "GitignoreValidator",
                        "HardcodedSecretValidator", "SensitiveFileValidator", "LargeFileValidator",
                        "MergeConflictValidator", "TodoCommentValidator", "SystemOutValidator",
                        "ConventionalCommitValidator", "SbomExistenceValidator", "CommitHistoryValidator",
                        "MigrationValidator", "HiddenCharacterValidator", "AgentConfigValidator",
                        "ReadmeVersionValidator");
    }

    @Test
    void writesSarifAlongsideJson() throws Exception {
        cleanProject();
        project.getModel().addDependency(dependency("com.example", "lib", "1.0-SNAPSHOT"));
        set("failOnError", false);

        mojo.execute();

        String sarif = Files.readString(root.resolve("target/hygiene-report.sarif"));
        assertThat(sarif).contains("\"version\": \"2.1.0\"", "HM-DEP-001");
    }

    @Test
    void sarifCanBeDisabled() throws Exception {
        cleanProject();
        set("generateSarif", false);

        mojo.execute();

        assertThat(root.resolve("target/hygiene-report.sarif")).doesNotExist();
    }

    private void baselineRepo() throws Exception {
        cleanProject();
        write(root, "old/A.java", "class A { void f() { System.out.println(1); } }");
        write(root, "pom.xml", "<project/>");
        TestGit.init(root);
        TestGit.commitAll(root);
        TestGit.git(root, "switch", "-q", "-c", "feature");
        set("baseline", true);
        set("checkSystemOut", true);
    }

    private String report() throws Exception {
        return Files.readString(root.resolve("target/hygiene-report.json"));
    }

    @Test
    void baselineReportsOnlyFindingsInChangedFiles() throws Exception {
        baselineRepo();
        write(root, "fresh/B.java", "class B { void f() { System.out.println(1); } }");

        mojo.execute();

        assertThat(report()).contains("fresh/B.java").doesNotContain("old/A.java");
    }

    @Test
    void baselineDoesNotConfuseModulesWithTheSameFileName() throws Exception {
        baselineRepo();
        write(root, "module/pom.xml", "<project/>");
        Finding inRootPom = Finding.of(Severity.WARNING, "V", "m", "X-1", FindingLocation.file("pom.xml"));
        Finding noLocation = Finding.of(Severity.WARNING, "V", "m", "X-1");
        Finding vulnerability = Finding.of(Severity.ERROR, "V", "m", "HM-VLN-001", FindingLocation.file("pom.xml"));

        assertThat(mojo.applyBaseline(List.of(inRootPom, noLocation, vulnerability), baselineContext(project)))
                .containsExactly(noLocation, vulnerability);

        MavenProject module = project(root.resolve("module"));
        assertThat(mojo.applyBaseline(List.of(inRootPom), baselineContext(module))).containsExactly(inRootPom);
    }

    @Test
    void baselineLeavesOldFindingsInAnEditedFileAlone() throws Exception {
        cleanProject();
        write(root, "app.properties", "db.password=hunter2hunter2\nx=1\n");
        TestGit.init(root);
        TestGit.commitAll(root);
        set("baseline", true);
        write(root, "app.properties", "db.password=hunter2hunter2\nx=1\ny=2\n");

        assertThatCode(mojo::execute).doesNotThrowAnyException();

        write(root, "app.properties", "db.password=hunter2hunter2\nx=1\napi.secret=hunter2hunter2\n");
        assertThatThrownBy(mojo::execute).isInstanceOf(MojoFailureException.class);
        assertThat(report()).contains("\"startLine\": 3").doesNotContain("\"startLine\": 1,");
    }

    @Test
    void baselineCountsPomFindingsForTheWholeFile() throws Exception {
        cleanProject();
        write(root, "pom.xml", "<project>\n<a/>\n</project>\n");
        TestGit.init(root);
        TestGit.commitAll(root);
        write(root, "pom.xml", "<project>\n<a/>\n<v>1-SNAPSHOT</v>\n</project>\n");
        // the version came from a property on another line
        Finding snapshot = Finding.of(Severity.ERROR, "V", "m", "HM-DEP-001", FindingLocation.at("pom.xml", 2));

        assertThat(mojo.applyBaseline(List.of(snapshot), baselineContext(project))).containsExactly(snapshot);
    }

    @Test
    void baselineKeepsTodoSummaryWhenMostTodosAreInUnchangedFile() throws Exception {
        cleanProject();
        write(root, "src/main/java/A.java", "class A {\n  // TODO first\n  // TODO second\n}\n");
        write(root, "pom.xml", "<project/>");
        TestGit.init(root);
        TestGit.commitAll(root);
        TestGit.git(root, "switch", "-q", "-c", "feature");
        write(root, "src/main/java/B.java", "class B {\n  // TODO added on branch\n}\n");
        set("baseline", true);
        set("checkTodos", true);

        mojo.execute();

        assertThat(report())
                .contains("HM-SRC-003")
                .contains("3 TODO/FIXME/HACK comments found")
                .contains("src/main/java/A.java: 2 (lines 2, 3)")
                .contains("src/main/java/B.java: 1 (line 2)");
    }

    private static final String WAIVER = "{\"waivers\": [{\"ruleId\": \"HM-DEP-001\", \"file\": \"pom.xml\","
            + " \"match\": \"com.example:lib\", \"reason\": \"release is late\", \"expires\": \"%s\"}]}";

    @Test
    void waivedFindingDoesNotFailTheBuildUntilItExpires() throws Exception {
        cleanProject();
        project.getModel().addDependency(dependency("com.example", "lib", "1.0-SNAPSHOT"));

        write(root, "hygiene-waivers.json", WAIVER.formatted("2999-12-31"));
        assertThatCode(mojo::execute).doesNotThrowAnyException();
        assertThat(report()).doesNotContain("HM-DEP-001");

        write(root, "hygiene-waivers.json", WAIVER.formatted("2020-01-31"));
        assertThatThrownBy(mojo::execute).isInstanceOf(MojoFailureException.class);
        assertThat(report()).contains("the waiver for this expired on 2020-01-31: release is late");
    }

    @Test
    void waiverCoversOnlyWhatItNames() throws Exception {
        cleanProject();
        project.getModel().addDependency(dependency("com.example", "other", "1.0-SNAPSHOT"));
        write(root, "hygiene-waivers.json", WAIVER.formatted("2999-12-31"));

        assertThatThrownBy(mojo::execute).isInstanceOf(MojoFailureException.class);
    }

    @Test
    void brokenOrMissingWaiverFileIsAConfigurationError() throws Exception {
        write(root, "hygiene-waivers.json", "{}");
        assertThatThrownBy(mojo::execute).isInstanceOf(MojoExecutionException.class).hasMessageContaining("waivers");

        // only the default may be missing
        set("waiverFile", "config/waivers.json");
        assertThatThrownBy(mojo::execute).isInstanceOf(MojoExecutionException.class)
                .hasMessageContaining("could not read waivers.json");
    }

    private static ValidationContext baselineContext(MavenProject project) {
        HygieneConfiguration cfg = new HygieneConfiguration();
        cfg.setBaseline(true);
        return TestProjects.context(project, cfg);
    }

    @Test
    void baselineReportsEverythingWhenTheBranchIsUnknown() throws Exception {
        baselineRepo();
        set("baselineBranch", "nope");

        mojo.execute();

        assertThat(report()).contains("old/A.java");
    }

    @Test
    void profileDecidesTheBuildOutcome() throws Exception {
        write(root, "README.md", "# demo");
        write(root, ".gitignore", GITIGNORE);

        set("profile", "strict");
        assertThatThrownBy(mojo::execute).hasMessageContaining("ERROR-level");

        set("profile", "SECURITY_ONLY");
        assertThatCode(mojo::execute).doesNotThrowAnyException();
        assertThat(report()).contains("\"findings\": []");

        set("profile", "RELAXED");
        project.getModel().addDependency(dependency("com.example", "lib", "1.0-SNAPSHOT"));
        assertThatCode(mojo::execute).doesNotThrowAnyException();
    }

    @Test
    void disabledRulesAreNotReportedAndDoNotFailTheBuild() throws Exception {
        cleanProject();
        project.getModel().addDependency(dependency("com.example", "lib", "1.0-SNAPSHOT"));
        project.getModel().addDependency(dependency("com.example", "range", "[1,2)"));
        set("disabledRules", List.of("hm-dep-001"));

        assertThatThrownBy(mojo::execute).isInstanceOf(MojoFailureException.class);
        assertThat(report()).contains("HM-DEP-002").doesNotContain("HM-DEP-001");

        set("disabledRules", List.of("HM-DEP-001", "HM-DEP-002"));
        assertThatCode(mojo::execute).doesNotThrowAnyException();
    }

    @Test
    void customRulesCanBeDisabledById() throws Exception {
        cleanProject();
        project.getProperties().setProperty(MarkerRule.PROPERTY, "report");
        set("enableSpiRules", true);
        set("disabledRules", List.of("TEST-001"));

        mojo.execute();

        assertThat(report()).contains("TEST-002").doesNotContain("TEST-001");
    }

    @Test
    void invalidConfigurationIsAnExecutionError() throws Exception {
        set("profile", "lax");
        assertThatThrownBy(mojo::execute).isInstanceOf(MojoExecutionException.class)
                .hasMessageContaining("invalid configuration: unknown profile 'lax'");

        set("profile", "DEFAULT");
        set("maxFileSizeMb", 0);
        assertThatThrownBy(mojo::execute).isInstanceOf(MojoExecutionException.class)
                .hasMessageContaining("maxFileSizeMb");
    }

    @Test
    void spiRulesAreDiscoveredDespiteABrokenRegistration() throws Exception {
        project.getProperties().setProperty(MarkerRule.PROPERTY, "report");

        List<Finding> findings = mojo.runSpiRules(TestProjects.context(project));

        assertThat(findings).extracting(Finding::ruleId)
                .containsExactly("TEST-001", "TEST-002", "TEST-001", "TEST-002");
        assertThat(findings).extracting(Finding::validatorName).containsOnly("Marker rule");
    }

    @Test
    void rootOnlySpiRulesAreSkippedInModules() {
        project.getProperties().setProperty(MarkerRule.PROPERTY, "report");

        assertThat(mojo.runSpiRules(ValidationContext.builder().project(project).executionRoot(false).build()))
                .hasSize(2);
    }

    @Test
    void misbehavingSpiRulesDoNotBreakTheBuild() {
        for (String mode : List.of("throw", "null")) {
            project.getProperties().setProperty(MarkerRule.PROPERTY, mode);
            assertThat(mojo.runSpiRules(TestProjects.context(project))).isEmpty();
        }
    }

    @Test
    void namesTheCustomRulesThatWereBuiltForTheOldPackage() throws Exception {
        write(root, "rules/META-INF/services/io.github.abhinandanjoshii.hygiene.spi.HygieneRule",
                "# our rules\ncom.acme.ArtifactIdRule\n\ncom.acme.OwnerRule # since 1.2\n");
        write(root, "plugin/META-INF/services/io.github.abhinandanjoshii.hygiene.spi.HygieneRule", "# no rules here\n");
        List<String> errors = new ArrayList<>();
        mojo.setLog(new SystemStreamLog() {
            @Override
            public void error(CharSequence content) {
                errors.add(content.toString());
            }
        });

        try (URLClassLoader loader = new URLClassLoader(new URL[]{
                root.resolve("rules").toUri().toURL(), root.resolve("plugin").toUri().toURL()}, null)) {
            mojo.reportOldRules(loader);
        }

        assertThat(errors).hasSize(2).allSatisfy(e -> assertThat(e).contains("did not run", "io.github.hygienelabs"));
        assertThat(errors.get(0)).contains("com.acme.ArtifactIdRule");
        assertThat(errors.get(1)).contains("com.acme.OwnerRule").doesNotContain("since");
    }

    @Test
    void spiRulesCanBeDisabled() throws Exception {
        cleanProject();
        project.getProperties().setProperty(MarkerRule.PROPERTY, "report");

        mojo.execute();
        assertThat(report()).doesNotContain("TEST-001");

        set("enableSpiRules", true);
        mojo.execute();
        assertThat(report()).contains("TEST-001");
    }
}
