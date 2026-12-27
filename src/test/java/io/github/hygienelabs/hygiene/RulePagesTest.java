package io.github.hygienelabs.hygiene;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.hygienelabs.hygiene.report.SarifReportWriter;
import org.apache.maven.model.Model;
import org.apache.maven.model.io.xpp3.MavenXpp3Reader;
import org.apache.maven.project.MavenProject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.IOException;
import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static io.github.hygienelabs.hygiene.TestProjects.write;
import static org.assertj.core.api.Assertions.assertThat;

// runs the examples in docs/rules, so that a page can't say something that the plugin doesn't do
class RulePagesTest {

    private static final Path PAGES = Path.of("docs", "rules");

    // these need more than a few small files. their own tests cover them
    private static final Set<String> NOT_RUN = Set.of(
            "HM-BLD-002",                             // a large file
            "HM-LIC-001", "HM-LIC-002", "HM-LIC-003", // poms of dependencies in the local repository
            "HM-VLN-001", "HM-VLN-002",               // an answer of OSV.dev
            "HM-GOV-006");                            // a release tag in git

    // `path`, on `main`: and then the content, as a code block or as HTML when it has characters that
    // would be a finding in the page itself
    private static final Pattern FILE = Pattern.compile(
            "^`(?<path>[^`\n]+)`(?:, (?<commit>[^\n]+))?:\n\n(?:```\\w+\n(?<text>.*?)^```$|<pre><code>(?<html>.*?)</code></pre>)",
            Pattern.MULTILINE | Pattern.DOTALL);
    private static final Pattern COMMIT_MESSAGES = Pattern.compile(
            "^Commit messages:\n\n```text\n(.*?)^```$", Pattern.MULTILINE | Pattern.DOTALL);
    private static final Pattern SETTING = Pattern.compile("turn it on with `-Dhygiene\\.(\\w+)=true`");
    private static final Pattern CHARACTER = Pattern.compile("&#x([0-9A-F]+);");

    private static final int ON_MAIN = 0;
    private static final int NOT_COMMITTED = Integer.MAX_VALUE;

    @TempDir
    Path folder;

    // the project of the example that runs
    private Path root;

    static Stream<String> ids() throws IOException {
        try (Stream<Path> pages = Files.list(PAGES)) {
            return pages.map(p -> p.getFileName().toString().replace(".md", "")).sorted().toList().stream();
        }
    }

    static Stream<String> idsWithExamples() throws IOException {
        return ids().filter(id -> !NOT_RUN.contains(id));
    }

    @Test
    void eachRuleHasAPageAndALinkToIt() throws IOException {
        List<String> linked = Pattern.compile("^\\| \\[`(HM-[A-Z]+-\\d+)`]\\(rules/\\1\\.md\\) \\|", Pattern.MULTILINE)
                .matcher(Files.readString(Path.of("docs", "rules.md"))).results().map(m -> m.group(1)).distinct().sorted().toList();

        assertThat(ids()).allMatch(SarifReportWriter::isBuiltInRule).containsExactlyElementsOf(linked);
    }

    @ParameterizedTest
    @MethodSource("ids")
    void theFactsAreTheOnesInTheTable(String id) throws IOException {
        String row = Files.readString(Path.of("docs", "rules.md")).lines()
                .filter(line -> line.startsWith("| [`" + id + "`]")).findFirst().orElseThrow();
        String[] cells = row.split("\\|");

        assertThat(page(id))
                .startsWith("# " + id + ": ")
                .contains("**Severity:** " + cells[3].strip() + " · ", "**Validator:** `" + cells[2].strip() + "`")
                .contains("`-Dhygiene.disabledRules=" + id + "`", "`\"ruleId\": \"" + id + "\"`");
        assertThat(SETTING.matcher(page(id)).find()).isEqualTo(row.contains("(opt-in)"));
    }

    @ParameterizedTest
    @MethodSource("idsWithExamples")
    void theExamplesUnderReportedAreReported(String id) throws Exception {
        String severities = between(page(id), "**Severity:** ", " · ");

        for (String example : examples(id, "## Reported\n", "## Not reported\n")) {
            // an INFO that says "could not be checked" doesn't count
            assertThat(findings(id, example)).as(example)
                    .isNotEmpty().allMatch(severity -> List.of(severities.split(" / ")).contains(severity));
        }
    }

    @ParameterizedTest
    @MethodSource("idsWithExamples")
    void theOthersAreNot(String id) throws Exception {
        for (String example : examples(id, "## Not reported\n", "## How to fix it\n")) {
            assertThat(findings(id, example)).as(example).isEmpty();
        }
    }

    // a section can have more than one, each further one has a heading of its own
    private static List<String> examples(String id, String from, String to) throws IOException {
        List<String> examples = List.of(("\n" + between(page(id), from, to)).split("\n### "));
        assertThat(examples.subList(1, examples.size())).as("examples without a file that the test can read")
                .allMatch(example -> !files(example).isEmpty() || COMMIT_MESSAGES.matcher(example).find());
        return examples;
    }

    // the severities of what the rule reports in an example
    private List<String> findings(String id, String example) throws Exception {
        String page = page(id);
        root = Files.createTempDirectory(folder, "example");
        create(files(example), example);

        MavenProject project = project();
        HygieneMojo mojo = TestMojo.create(project, root);
        TestMojo.set(mojo, "failOnError", false);
        for (Matcher setting = SETTING.matcher(page); setting.find(); ) TestMojo.set(mojo, setting.group(1), true);
        mojo.execute();

        List<String> severities = new ArrayList<>();
        for (JsonNode finding : new ObjectMapper().readTree(root.resolve("target/hygiene-report.json").toFile()).get("findings")) {
            if (finding.get("ruleId").asText().equals(id)) severities.add(finding.get("severity").asText());
        }
        return severities;
    }

    private void create(List<ExampleFile> files, String example) throws Exception {
        assertThat(files.stream().map(file -> file.path() + " " + file.commit()))
                .as("one file twice, a further example needs a heading with ###").doesNotHaveDuplicates();

        Matcher messages = COMMIT_MESSAGES.matcher(example);
        if (messages.find()) {
            TestGit.init(root);
            for (String message : messages.group(1).split("\n")) TestGit.commit(root, message);
        }
        if (files.stream().anyMatch(file -> file.commit() == ON_MAIN)) TestGit.init(root);

        for (int commit : files.stream().mapToInt(ExampleFile::commit).distinct().sorted().toArray()) {
            for (ExampleFile file : files) {
                if (file.commit() == commit) write(root, file.path(), file.content());
            }
            if (commit != NOT_COMMITTED) TestGit.commitAll(root);
            if (commit == ON_MAIN) TestGit.git(root, "checkout", "-q", "-b", "feature");
        }
    }

    private record ExampleFile(String path, int commit, String content) {}

    private static List<ExampleFile> files(String example) {
        List<ExampleFile> files = new ArrayList<>();
        for (Matcher m = FILE.matcher(example); m.find(); ) {
            String content = m.group("text") != null ? m.group("text") : characters(m.group("html"));
            files.add(new ExampleFile(m.group("path"), commit(m.group("commit")), content));
        }
        return files;
    }

    private static int commit(String text) {
        if (text == null) return NOT_COMMITTED;
        return switch (text) {
            case "on `main`" -> ON_MAIN;
            case "on your branch", "in the first commit of your branch" -> 1;
            case "in the second commit" -> 2;
            default -> throw new IllegalArgumentException("unknown commit: " + text);
        };
    }

    private static String characters(String html) {
        return CHARACTER.matcher(html).replaceAll(m -> Character.toString(Integer.parseInt(m.group(1), 16)))
                .replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&");
    }

    // the pages only show the part of the pom that matters
    private MavenProject project() throws Exception {
        Path pom = root.resolve("pom.xml");
        String part = Files.exists(pom) ? Files.readString(pom) : "";
        Model model = new MavenXpp3Reader().read(new StringReader("<project>" + part + "</project>"));
        model.setGroupId("com.example");
        model.setArtifactId("shop");
        model.setVersion("1.0.0");

        MavenProject project = new MavenProject(model);
        project.setOriginalModel(model.clone());
        project.setFile(pom.toFile());
        project.setExecutionRoot(true);
        return project;
    }

    private static String page(String id) throws IOException {
        return Files.readString(PAGES.resolve(id + ".md"));
    }

    private static String between(String text, String from, String to) {
        int start = text.indexOf(from) + from.length();
        return text.substring(start, text.indexOf(to, start));
    }
}
