package io.github.hygienelabs.hygiene.validator;

import io.github.hygienelabs.hygiene.model.Finding;
import io.github.hygienelabs.hygiene.model.FindingLocation;
import io.github.hygienelabs.hygiene.model.HygieneConfiguration;
import io.github.hygienelabs.hygiene.model.Severity;
import io.github.hygienelabs.hygiene.model.ValidationContext;
import org.apache.maven.artifact.versioning.ComparableVersion;
import org.apache.maven.project.MavenProject;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class ReadmeVersionValidator implements HygieneValidator {

    static final String RULE_ID = "HM-GOV-006";

    private static final List<String> DEFAULT_README_CANDIDATES =
            List.of("README.md", "README", "readme.md", "README.rst", "README.adoc", "README.txt");

    // a release tag, with or without the v; 1.0.0-rc1 is not a release, and 20240101 is a date
    private static final Pattern RELEASE_TAG = Pattern.compile("^v?(\\d+(?:\\.\\d+)+)$");

    private static final Pattern TAG = Pattern.compile("<(/?)([A-Za-z][\\w.-]*)(?:\\s[^<>]*)?>");
    private static final Pattern PROPERTY =
            Pattern.compile("<([\\w.-]+)>\\s*(v?\\d[0-9A-Za-z.+-]*)\\s*</\\1>");

    private record ShownVersion(String version, int line) {}

    private record Coordinates(String groupId, String artifactId) {}

    private record Property(String value, int line) {}

    private static final class Block {
        private String groupId;
        private String artifactId;
        private ShownVersion version;
    }

    @Override
    public ValidationScope scope() {
        return ValidationScope.ROOT_ONLY;
    }

    @Override
    public List<Finding> validate(ValidationContext context) {
        File root = context.getProjectRoot();
        File readme = readme(root, context.getConfiguration());
        if (readme == null) return List.of();

        Set<Coordinates> own = ownCoordinates(context);
        if (own.isEmpty()) return List.of();

        String text;
        try {
            // a stray byte in another encoding should not silence the rule
            text = new String(Files.readAllBytes(readme.toPath()), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return List.of();
        }

        List<ShownVersion> shown = shownVersions(text, own);
        if (shown.isEmpty()) return List.of();

        String newest = newestRelease(root);
        if (newest == null) return List.of();

        List<Finding> findings = new ArrayList<>();
        for (ShownVersion version : shown) {
            // a newer version than the newest tag is fine: the README is often
            // changed right before a release
            if (new ComparableVersion(version.version()).compareTo(new ComparableVersion(newest)) < 0) {
                findings.add(Finding.of(Severity.WARNING, getClass().getSimpleName(),
                        readme.getName() + ":" + version.line() + " shows version " + version.version()
                                + ", but the newest release is " + newest + ".",
                        RULE_ID, FindingLocation.at(readme.getName(), version.line())));
            }
        }
        findings.sort(Comparator.comparingInt(f -> f.location().startLine()));
        return List.copyOf(findings);
    }

    // the same candidates HM-GOV-001 accepts, compared ignoring case
    private static File readme(File root, HygieneConfiguration cfg) {
        List<String> candidates = HygieneConfiguration.overrideOrDefault(
                DEFAULT_README_CANDIDATES, cfg.getReadmeCandidates());
        File[] entries = root.listFiles(File::isFile);
        if (entries == null) return null;
        for (String candidate : candidates) {
            for (File entry : entries) {
                // symbolic links are not followed, as in the other file checks
                if (entry.getName().equalsIgnoreCase(candidate)
                        && !Files.isSymbolicLink(entry.toPath())) {
                    return entry;
                }
            }
        }
        return null;
    }

    // the root project and the reactor modules that share its version: a README
    // usually shows the library module, not the aggregator Maven was started in,
    // but a module with its own version has nothing to do with the release tags
    private static Set<Coordinates> ownCoordinates(ValidationContext context) {
        Set<Coordinates> own = new LinkedHashSet<>();
        MavenProject root = context.getProject();
        addCoordinates(own, root);
        for (MavenProject module : context.getReactorProjects()) {
            if (Objects.equals(module.getVersion(), root.getVersion())) {
                addCoordinates(own, module);
            }
        }
        return own;
    }

    private static void addCoordinates(Set<Coordinates> own, MavenProject project) {
        if (project.getGroupId() != null && project.getArtifactId() != null) {
            own.add(new Coordinates(project.getGroupId(), project.getArtifactId()));
        }
    }

    // the versions of the project's own coordinates, in <dependency>/<plugin> blocks
    // and in the short form group:artifact:version
    static List<ShownVersion> shownVersions(String text, Set<Coordinates> own) {
        List<ShownVersion> shown = new ArrayList<>();
        Map<String, Property> properties = properties(text);
        shortFormVersions(text, own, shown);
        blockVersions(text, own, properties, shown);
        return shown;
    }

    private static void shortFormVersions(String text, Set<Coordinates> own, List<ShownVersion> shown) {
        List<String> lines = text.lines().toList();
        for (Coordinates coordinates : own) {
            // no word character in front, so notcom.example:demo is another library
            Pattern shortForm = Pattern.compile("(?<![A-Za-z0-9_.-])"
                    + Pattern.quote(coordinates.groupId()) + ":" + Pattern.quote(coordinates.artifactId())
                    + ":(v?\\d[0-9A-Za-z.+-]*)");
            for (int i = 0; i < lines.size(); i++) {
                Matcher matcher = shortForm.matcher(lines.get(i));
                while (matcher.find()) addIfLiteral(shown, matcher.group(1), i + 1);
            }
        }
    }

    // a stack, so a <plugin> with its own <dependencies> and a <dependency> with
    // <exclusions> keep their own coordinates; only direct children count
    private static void blockVersions(String text, Set<Coordinates> own,
                                      Map<String, Property> properties, List<ShownVersion> shown) {
        Deque<String> tags = new ArrayDeque<>();
        Deque<Block> blocks = new ArrayDeque<>();
        Matcher matcher = TAG.matcher(text);
        int line = 1;
        int scanned = 0;
        String element = null;
        int elementLine = 0;
        int elementTextStart = 0;

        while (matcher.find()) {
            line += countNewlines(text, scanned, matcher.start());
            scanned = matcher.start();
            boolean closing = !matcher.group(1).isEmpty();
            String name = matcher.group(2);

            if (!closing) {
                if (name.equals("dependency") || name.equals("plugin")) blocks.push(new Block());
                if ((name.equals("groupId") || name.equals("artifactId") || name.equals("version"))
                        && (tags.peek() != null
                                && (tags.peek().equals("dependency") || tags.peek().equals("plugin")))) {
                    element = name;
                    elementLine = line;
                    elementTextStart = matcher.end();
                }
                tags.push(name);
            } else {
                if (name.equals(element) && !blocks.isEmpty()) {
                    String value = text.substring(elementTextStart, matcher.start()).strip();
                    Block block = blocks.peek();
                    switch (element) {
                        case "groupId" -> block.groupId = resolve(value, properties);
                        case "artifactId" -> block.artifactId = resolve(value, properties);
                        case "version" -> block.version = resolveVersion(value, properties, elementLine);
                        default -> { }
                    }
                    element = null;
                }
                if ((name.equals("dependency") || name.equals("plugin"))
                        && name.equals(tags.peek()) && !blocks.isEmpty()) {
                    Block block = blocks.pop();
                    if (block.version != null
                            && own.contains(new Coordinates(block.groupId, block.artifactId))) {
                        addIfLiteral(shown, block.version.version(), block.version.line());
                    }
                }
                // pop up to the matching open tag; a stray close changes nothing
                if (tags.contains(name)) {
                    while (!tags.isEmpty() && !tags.pop().equals(name)) {
                        // unclosed inner tags are dropped with their parent
                    }
                }
            }
        }
    }

    private static int countNewlines(String text, int from, int to) {
        int count = 0;
        for (int i = from; i < to; i++) if (text.charAt(i) == '\n') count++;
        return count;
    }

    // versions a README defines itself, as in <demo.version>0.7.3</demo.version>
    private static Map<String, Property> properties(String text) {
        Map<String, Property> properties = new HashMap<>();
        Matcher matcher = PROPERTY.matcher(text);
        int line = 1;
        int scanned = 0;
        while (matcher.find()) {
            line += countNewlines(text, scanned, matcher.start());
            scanned = matcher.start();
            String name = matcher.group(1);
            if (!name.equals("groupId") && !name.equals("artifactId") && !name.equals("version")) {
                properties.putIfAbsent(name, new Property(matcher.group(2), line));
            }
        }
        return properties;
    }

    private static String resolve(String value, Map<String, Property> properties) {
        Property property = property(value, properties);
        return property != null ? property.value() : value;
    }

    // the finding points at the property definition, because that is the line to change
    private static ShownVersion resolveVersion(String value, Map<String, Property> properties, int line) {
        Property property = property(value, properties);
        return property != null
                ? new ShownVersion(property.value(), property.line())
                : new ShownVersion(value, line);
    }

    private static Property property(String value, Map<String, Property> properties) {
        if (value.startsWith("${") && value.endsWith("}")) {
            return properties.get(value.substring(2, value.length() - 1));
        }
        return null;
    }

    // only a literal release version counts: a placeholder, a range, LATEST or a
    // word says nothing about the release shown
    private static void addIfLiteral(List<ShownVersion> shown, String version, int line) {
        // 1.x and 1.+ stand for any version; check before the trailing + is cut off below
        for (String segment : version.strip().split("\\.")) {
            if (segment.equalsIgnoreCase("x") || segment.equals("*") || segment.equals("+")) return;
        }
        // the short form can end a sentence: use com.example:demo:1.0.0.
        String value = version.strip().replaceAll("[.+-]+$", "");
        if (value.toLowerCase(Locale.ROOT).startsWith("v")) value = value.substring(1);
        if (!value.matches("\\d[0-9A-Za-z.+-]*")) return;
        ShownVersion candidate = new ShownVersion(value, line);
        if (!shown.contains(candidate)) shown.add(candidate);
    }

    // null when there is no git, no commit yet, or no release tag on this branch:
    // without tags the rule stays silent
    static String newestRelease(File root) {
        String output;
        try {
            // only tags that belong to the current branch, so that a branch for
            // old versions gets no finding
            output = Commands.gitOutput(root, "tag", "--merged", "HEAD");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } catch (IOException e) {
            return null;
        }
        if (output == null) return null;

        String newest = null;
        for (String tag : output.lines().toList()) {
            Matcher matcher = RELEASE_TAG.matcher(tag.strip());
            if (!matcher.matches()) continue;
            String version = matcher.group(1);
            if (newest == null
                    || new ComparableVersion(version).compareTo(new ComparableVersion(newest)) > 0) {
                newest = version;
            }
        }
        return newest;
    }
}
