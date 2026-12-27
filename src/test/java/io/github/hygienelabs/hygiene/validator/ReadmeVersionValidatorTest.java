package io.github.hygienelabs.hygiene.validator;

import io.github.hygienelabs.hygiene.TestGit;
import io.github.hygienelabs.hygiene.TestProjects;
import io.github.hygienelabs.hygiene.model.HygieneConfiguration;
import io.github.hygienelabs.hygiene.model.ValidationContext;
import org.apache.maven.project.MavenProject;
import io.github.hygienelabs.hygiene.model.Finding;
import io.github.hygienelabs.hygiene.model.Severity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;

import static io.github.hygienelabs.hygiene.TestProjects.context;
import static io.github.hygienelabs.hygiene.TestProjects.write;
import static org.assertj.core.api.Assertions.assertThat;

class ReadmeVersionValidatorTest {

    @TempDir
    Path root;

    private final ReadmeVersionValidator validator = new ReadmeVersionValidator();

    // a repository whose newest release tag is v0.8.0, with the given README
    private List<Finding> check(String readme) throws Exception {
        return check(readme, "v0.7.3", "v0.8.0");
    }

    private List<Finding> check(String readme, String... tags) throws Exception {
        TestGit.init(root);
        write(root, "pom.xml", "<project/>");
        TestGit.commitAll(root);
        for (String tag : tags) TestGit.git(root, "tag", "-f", tag);
        if (readme != null) write(root, "README.md", readme);
        return validator.validate(context(root));
    }

    @Test
    void oldVersionInDependencyBlockIsReportedWithItsLine() throws Exception {
        List<Finding> findings = check("""
                # demo

                ```xml
                <dependency>
                    <groupId>com.example</groupId>
                    <artifactId>demo</artifactId>
                    <version>0.7.3</version>
                </dependency>
                ```
                """);

        assertThat(findings).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.WARNING);
            assertThat(f.ruleId()).isEqualTo("HM-GOV-006");
            assertThat(f.validatorName()).isEqualTo("ReadmeVersionValidator");
            assertThat(f.message())
                    .isEqualTo("README.md:7 shows version 0.7.3, but the newest release is 0.8.0.");
            assertThat(f.location().filePath()).isEqualTo("README.md");
            assertThat(f.location().startLine()).isEqualTo(7);
        });
    }

    @Test
    void oldVersionInPluginBlockIsReported() throws Exception {
        assertThat(check("""
                <plugin>
                    <groupId>com.example</groupId>
                    <artifactId>demo</artifactId>
                    <version>0.7.3</version>
                </plugin>
                """)).singleElement()
                .satisfies(f -> assertThat(f.message()).contains("shows version 0.7.3"));
    }

    @Test
    void oldVersionInShortFormIsReported() throws Exception {
        assertThat(check("Run `mvn com.example:demo:0.7.3:check`.\n"))
                .singleElement()
                .satisfies(f -> assertThat(f.message())
                        .isEqualTo("README.md:1 shows version 0.7.3, but the newest release is 0.8.0."));
    }

    @Test
    void blockOnOneLineIsRead() throws Exception {
        assertThat(check("<dependency><groupId>com.example</groupId>"
                + "<artifactId>demo</artifactId><version>0.7.3</version></dependency>\n"))
                .singleElement()
                .satisfies(f -> assertThat(f.message()).contains("shows version 0.7.3"));
    }

    @Test
    void currentAndNewerVersionsAreFine() throws Exception {
        assertThat(check("Use com.example:demo:0.8.0.\n")).isEmpty();
        assertThat(check("Use com.example:demo:0.9.0.\n")).isEmpty();
    }

    @Test
    void versionsOfOtherLibrariesAreNeverReported() throws Exception {
        assertThat(check("""
                <dependency>
                    <groupId>org.other</groupId>
                    <artifactId>demo</artifactId>
                    <version>0.1.0</version>
                </dependency>
                <dependency>
                    <groupId>com.example</groupId>
                    <artifactId>other</artifactId>
                    <version>0.1.0</version>
                </dependency>
                Or org.other:demo:0.1.0 and com.example:other:0.1.0.
                """)).isEmpty();
    }

    @Test
    void tagsWithoutVCountAndPreReleasesDoNot() throws Exception {
        assertThat(check("Use com.example:demo:0.7.3.\n", "0.8.0", "v1.0.0-rc1"))
                .singleElement()
                .satisfies(f -> assertThat(f.message()).contains("newest release is 0.8.0"));
    }

    @Test
    void onlyPreReleaseTagsMeansNoReleaseYet() throws Exception {
        assertThat(check("Use com.example:demo:0.7.3.\n", "v1.0.0-rc1")).isEmpty();
    }

    @Test
    void versionsAreComparedAsVersionsNotAsText() throws Exception {
        assertThat(check("Use com.example:demo:0.9.0.\n", "v0.10.0"))
                .singleElement()
                .satisfies(f -> assertThat(f.message()).contains("newest release is 0.10.0"));
    }

    @Test
    void tagOnAnotherBranchDoesNotCount() throws Exception {
        TestGit.init(root);
        write(root, "pom.xml", "<project/>");
        TestGit.commitAll(root);
        TestGit.git(root, "tag", "v0.8.0");
        TestGit.git(root, "checkout", "-q", "-b", "newer");
        TestGit.commit(root, "newer");
        TestGit.git(root, "tag", "v9.9.9");
        TestGit.git(root, "checkout", "-q", "main");
        write(root, "README.md", "Use com.example:demo:0.8.0.\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void withoutTagsTheRuleStaysSilent() throws Exception {
        assertThat(check("Use com.example:demo:0.1.0.\n", new String[0])).isEmpty();
    }

    @Test
    void withoutGitTheRuleStaysSilent() throws Exception {
        write(root, "README.md", "Use com.example:demo:0.1.0.\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void withoutReadmeThereIsNothingToCheck() throws Exception {
        assertThat(check(null)).isEmpty();
    }

    @Test
    void placeholderVersionIsIgnored() throws Exception {
        assertThat(check("""
                <dependency>
                    <groupId>com.example</groupId>
                    <artifactId>demo</artifactId>
                    <version>${demo.version}</version>
                </dependency>
                """)).isEmpty();
    }

    @Test
    void pluginWithItsOwnDependenciesKeepsItsVersion() throws Exception {
        assertThat(check("""
                <plugin>
                    <groupId>com.example</groupId>
                    <artifactId>demo</artifactId>
                    <version>0.7.3</version>
                    <dependencies>
                        <dependency>
                            <groupId>org.other</groupId>
                            <artifactId>lib</artifactId>
                            <version>1.0.0</version>
                        </dependency>
                    </dependencies>
                </plugin>
                """)).singleElement()
                .satisfies(f -> assertThat(f.message()).contains("shows version 0.7.3"));
    }

    @Test
    void exclusionsDoNotOverwriteTheDependency() throws Exception {
        assertThat(check("""
                <dependency>
                    <groupId>com.example</groupId>
                    <artifactId>demo</artifactId>
                    <version>0.7.3</version>
                    <exclusions>
                        <exclusion>
                            <groupId>org.other</groupId>
                            <artifactId>lib</artifactId>
                        </exclusion>
                    </exclusions>
                </dependency>
                """)).singleElement()
                .satisfies(f -> assertThat(f.message()).contains("shows version 0.7.3"));
    }

    @Test
    void reactorModuleCoordinatesCount() throws Exception {
        TestGit.init(root);
        write(root, "pom.xml", "<project/>");
        TestGit.commitAll(root);
        TestGit.git(root, "tag", "v0.8.0");
        write(root, "README.md", "Use com.example:demo-core:0.7.3.\n");
        MavenProject module = new MavenProject();
        module.setGroupId("com.example");
        module.setArtifactId("demo-core");
        module.setVersion("1.0.0"); // same as the root project in TestProjects
        ValidationContext context = ValidationContext.builder()
                .project(TestProjects.project(root))
                .configuration(new HygieneConfiguration())
                .reactorProjects(List.of(module))
                .build();

        assertThat(validator.validate(context)).singleElement()
                .satisfies(f -> assertThat(f.message()).contains("shows version 0.7.3"));
    }

    @Test
    void moduleWithItsOwnVersionIsIgnored() throws Exception {
        TestGit.init(root);
        write(root, "pom.xml", "<project/>");
        TestGit.commitAll(root);
        TestGit.git(root, "tag", "v0.8.0");
        write(root, "README.md", "Use com.example:demo-core:0.7.3.\n");
        MavenProject module = new MavenProject();
        module.setGroupId("com.example");
        module.setArtifactId("demo-core");
        module.setVersion("0.7.3");
        ValidationContext context = ValidationContext.builder()
                .project(TestProjects.project(root))
                .configuration(new HygieneConfiguration())
                .reactorProjects(List.of(module))
                .build();

        assertThat(validator.validate(context)).isEmpty();
    }

    @Test
    void lowercaseReadmeIsRead() throws Exception {
        TestGit.init(root);
        write(root, "pom.xml", "<project/>");
        TestGit.commitAll(root);
        TestGit.git(root, "tag", "v0.8.0");
        write(root, "readme.md", "Use com.example:demo:0.7.3.\n");

        assertThat(validator.validate(context(root))).singleElement()
                .satisfies(f -> assertThat(f.message()).startsWith("readme.md:1 shows version 0.7.3"));
    }

    @Test
    void versionDefinedInTheReadmeItselfIsResolved() throws Exception {
        assertThat(check("""
                <properties>
                    <demo.version>0.7.3</demo.version>
                </properties>
                <dependency>
                    <groupId>com.example</groupId>
                    <artifactId>demo</artifactId>
                    <version>${demo.version}</version>
                </dependency>
                """)).singleElement()
                .satisfies(f -> {
                    assertThat(f.message()).contains("README.md:2 shows version 0.7.3");
                    assertThat(f.location().startLine()).isEqualTo(2);
                });
    }

    @Test
    void vPrefixedShownVersionCounts() throws Exception {
        assertThat(check("Use com.example:demo:v0.7.3.\n")).singleElement()
                .satisfies(f -> assertThat(f.message()).contains("shows version 0.7.3"));
    }

    @Test
    void dateTagIsNotARelease() throws Exception {
        assertThat(check("Use com.example:demo:0.7.3.\n", "20240101")).isEmpty();
        assertThat(check("Use com.example:demo:0.7.3.\n", "v0.8.0", "20240101"))
                .singleElement()
                .satisfies(f -> assertThat(f.message()).contains("newest release is 0.8.0"));
    }

    @Test
    void wildcardVersionsAreIgnored() throws Exception {
        assertThat(check("Use com.example:demo:1.x or com.example:demo:1.+.\n")).isEmpty();
        assertThat(check("""
                <dependency>
                    <groupId>com.example</groupId>
                    <artifactId>demo</artifactId>
                    <version>1.x</version>
                </dependency>
                """)).isEmpty();
    }

    @Test
    @Timeout(10)
    void manyUnclosedTagsStayFast() throws Exception {
        assertThat(check("<a ".repeat(50_000) + "\nUse com.example:demo:0.7.3.\n"))
                .singleElement()
                .satisfies(f -> assertThat(f.message()).contains("shows version 0.7.3"));
    }

    @Test
    void shortFormNeedsAWordBoundary() throws Exception {
        assertThat(check("Use notcom.example:demo:0.1.0.\n")).isEmpty();
    }
}
