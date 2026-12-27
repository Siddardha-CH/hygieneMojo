package io.github.hygienelabs.hygiene.report;

import io.github.hygienelabs.hygiene.json.Json;
import io.github.hygienelabs.hygiene.model.Finding;
import io.github.hygienelabs.hygiene.model.FindingLocation;
import io.github.hygienelabs.hygiene.model.Severity;
import org.apache.maven.plugin.logging.Log;

import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class SarifReportWriter {

    public static final String REPORT_FILENAME = "hygiene-report.sarif";

    static final String SCHEMA =
            "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";
    static final String INFORMATION_URI = "https://github.com/HygieneLabs/hygieneMojo";
    private static final String RULE_PAGES = INFORMATION_URI + "/blob/main/docs/rules/";

    record Rule(String name, String description, Severity defaultSeverity) {}

    static final Map<String, Rule> RULES = Map.ofEntries(
            Map.entry("HM-GOV-001", new Rule("MissingReadme", "README file is missing", Severity.WARNING)),
            Map.entry("HM-GOV-002", new Rule("MissingLicense", "LICENSE file is missing", Severity.WARNING)),
            Map.entry("HM-GOV-003", new Rule("IncompleteGitignore", ".gitignore is missing or incomplete", Severity.WARNING)),
            Map.entry("HM-GOV-004", new Rule("NoSbom", "No SBOM file found in build output", Severity.WARNING)),
            Map.entry("HM-GOV-005", new Rule("EmptySbom", "SBOM file exists but lists no components", Severity.WARNING)),
            Map.entry("HM-GOV-006", new Rule("OldReadmeVersion", "README shows an older version than the newest release", Severity.WARNING)),
            Map.entry("HM-DEP-001", new Rule("SnapshotDependency", "SNAPSHOT dependency", Severity.ERROR)),
            Map.entry("HM-DEP-002", new Rule("VersionRange", "Dependency declared with a version range", Severity.ERROR)),
            Map.entry("HM-DEP-003", new Rule("TestLibraryScope", "Test library outside test scope", Severity.WARNING)),
            Map.entry("HM-DEP-004", new Rule("DuplicateDependency", "Duplicate dependency declaration", Severity.WARNING)),
            Map.entry("HM-DEP-005", new Rule("UnpinnedPlugin", "Build plugin without explicit version", Severity.WARNING)),
            Map.entry("HM-SEC-001", new Rule("HardcodedSecret", "Hardcoded secret", Severity.ERROR)),
            Map.entry("HM-SEC-002", new Rule("HighEntropyString", "High-entropy string, possible secret", Severity.WARNING)),
            Map.entry("HM-SEC-003", new Rule("UnignoredSensitiveFile", "Sensitive file is committed or not excluded by .gitignore", Severity.ERROR)),
            Map.entry("HM-SEC-004", new Rule("SecretInHistory", "Secret in a commit of this branch, removed later", Severity.ERROR)),
            Map.entry("HM-SRC-001", new Rule("MergeConflictMarker", "Unresolved merge conflict marker", Severity.ERROR)),
            Map.entry("HM-SRC-002", new Rule("ConsoleOutput", "Console output instead of a logger", Severity.WARNING)),
            Map.entry("HM-SRC-003", new Rule("TodoComments", "TODO/FIXME comments", Severity.INFO)),
            Map.entry("HM-SRC-004", new Rule("HiddenCharacters", "Characters that a reviewer can't see", Severity.ERROR)),
            Map.entry("HM-BLD-001", new Rule("JavaVersionMismatch", "Inconsistent Java version properties", Severity.WARNING)),
            Map.entry("HM-BLD-002", new Rule("LargeFile", "Large file committed to the repository", Severity.WARNING)),
            Map.entry("HM-LIC-001", new Rule("NoLicense", "Dependency has no license declared", Severity.WARNING)),
            Map.entry("HM-LIC-002", new Rule("DeniedLicense", "Dependency uses a denied license", Severity.ERROR)),
            Map.entry("HM-LIC-003", new Rule("UnknownLicense", "Dependency license is unknown or not in the allowed list", Severity.WARNING)),
            Map.entry("HM-VLN-001", new Rule("KnownVulnerability", "Dependency has a known vulnerability", Severity.ERROR)),
            Map.entry("HM-VLN-002", new Rule("OsvApiUnavailable", "Could not reach the OSV vulnerability database", Severity.INFO)),
            Map.entry("HM-AI-001", new Rule("UnpinnedMcpServer", "MCP server without a fixed version", Severity.WARNING)),
            Map.entry("HM-AI-002", new Rule("McpCredential", "Credential in an MCP configuration", Severity.ERROR)),
            Map.entry("HM-AI-003", new Rule("UnrestrictedAgent", "AI agent may run any shell command without asking", Severity.WARNING)),
            Map.entry("HM-AI-004", new Rule("LocalPathForAgent", "Path of one developer's machine in an AI agent file", Severity.INFO)),
            Map.entry("HM-DB-001", new Rule("ChangedMigration", "Migration was changed after it was merged", Severity.ERROR)),
            Map.entry("HM-DB-002", new Rule("DuplicateMigration", "Two migrations have the same version", Severity.ERROR)),
            Map.entry("HM-DB-003", new Rule("OutOfOrderMigration", "New migration has a lower version than a merged one", Severity.WARNING)),
            Map.entry("HM-SCM-001", new Rule("NonConventionalCommit", "Commit message does not follow Conventional Commits", Severity.WARNING))
    );

    private SarifReportWriter() {}

    public static boolean isBuiltInRule(String ruleId) {
        return RULES.containsKey(ruleId);
    }

    public static void write(List<Finding> findings, String toolVersion, File buildDirectory,
                             File projectRoot, File sourceRoot, Log log) {
        write(findings, toolVersion, buildDirectory, projectRoot, sourceRoot, log, findings.isEmpty());
    }

    // quiet: the path is logged at debug level, for a module without findings of its own
    public static void write(List<Finding> findings, String toolVersion, File buildDirectory,
                             File projectRoot, File sourceRoot, Log log, boolean quiet) {
        if (!buildDirectory.exists() && !buildDirectory.mkdirs()) {
            log.warn("HygieneMojo: could not create " + buildDirectory + " for the SARIF report");
            return;
        }
        File outputFile = new File(buildDirectory, REPORT_FILENAME);
        try {
            Files.writeString(outputFile.toPath(), toSarif(findings, toolVersion, projectRoot, sourceRoot),
                    StandardCharsets.UTF_8);
            String message = "HygieneMojo: SARIF report written to " + outputFile.getAbsolutePath();
            if (quiet) {
                log.debug(message);
            } else {
                log.info(message);
            }
        } catch (IOException e) {
            log.warn("HygieneMojo: could not write SARIF report — " + e.getMessage());
        }
    }

    static String toSarif(List<Finding> findings, String toolVersion, File projectRoot, File sourceRoot) {
        Map<String, Integer> ruleIndex = new LinkedHashMap<>();
        Map<String, Finding> firstByRule = new LinkedHashMap<>();
        for (Finding f : findings) {
            String id = ruleId(f);
            if (!ruleIndex.containsKey(id)) {
                ruleIndex.put(id, ruleIndex.size());
                firstByRule.put(id, f);
            }
        }

        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"$schema\": ").append(Json.quote(SCHEMA)).append(",\n");
        sb.append("  \"version\": \"2.1.0\",\n");
        sb.append("  \"runs\": [\n    {\n");
        sb.append("      \"tool\": {\n        \"driver\": {\n");
        sb.append("          \"name\": \"HygieneMojo\",\n");
        sb.append("          \"version\": ").append(Json.quote(toolVersion == null ? "unknown" : toolVersion)).append(",\n");
        sb.append("          \"informationUri\": ").append(Json.quote(INFORMATION_URI)).append(",\n");
        sb.append("          \"rules\": [");
        List<String> rules = new ArrayList<>();
        for (Map.Entry<String, Finding> e : firstByRule.entrySet()) {
            rules.add(rule(e.getKey(), e.getValue()));
        }
        appendArray(sb, rules, "            ");
        sb.append("\n        }\n      },\n");

        sb.append("      \"originalUriBaseIds\": {\n");
        sb.append("        \"%SRCROOT%\": { \"uri\": ").append(Json.quote(directoryUri(sourceRoot))).append(" }\n");
        sb.append("      },\n");

        sb.append("      \"results\": [");
        List<String> results = new ArrayList<>();
        for (Finding f : findings) {
            results.add(result(f, ruleIndex.get(ruleId(f)), projectRoot, sourceRoot));
        }
        appendArray(sb, results, "        ");
        sb.append("\n    }\n  ]\n}\n");
        return sb.toString();
    }

    private static String rule(String id, Finding sample) {
        Rule meta = RULES.get(id);
        String name = meta != null ? meta.name() : sample.validatorName();
        String description = meta != null ? meta.description() : sample.validatorName();
        Severity level = meta != null ? meta.defaultSeverity() : sample.severity();
        return "{\"id\": " + Json.quote(id)
                + ", \"name\": " + Json.quote(name)
                + ", \"shortDescription\": {\"text\": " + Json.quote(description) + "}"
                + ", \"helpUri\": " + Json.quote(meta != null ? RULE_PAGES + id + ".md" : INFORMATION_URI)
                + ", \"properties\": {\"validator\": " + Json.quote(sample.validatorName()) + "}"
                + ", \"defaultConfiguration\": {\"level\": " + Json.quote(level(level)) + "}}";
    }

    private static String result(Finding f, int index, File projectRoot, File sourceRoot) {
        // code scanning rejects results without a location, so fall back to the module pom
        FindingLocation loc = f.location() != null ? f.location() : FindingLocation.file("pom.xml");

        StringBuilder sb = new StringBuilder();
        sb.append("{\"ruleId\": ").append(Json.quote(ruleId(f)))
          .append(", \"ruleIndex\": ").append(index)
          .append(", \"level\": ").append(Json.quote(level(f.severity())))
          .append(", \"message\": {\"text\": ").append(Json.quote(f.message())).append("}")
          .append(", \"locations\": [{\"physicalLocation\": {\"artifactLocation\": {\"uri\": ")
          .append(Json.quote(artifactUri(loc.filePath(), projectRoot, sourceRoot)))
          .append(", \"uriBaseId\": \"%SRCROOT%\"}");
        if (loc.hasRegion()) {
            sb.append(", \"region\": {\"startLine\": ").append(loc.startLine())
              .append(", \"endLine\": ").append(loc.endLine()).append("}");
        }
        sb.append("}}]}");
        return sb.toString();
    }

    private static void appendArray(StringBuilder sb, List<String> items, String indent) {
        if (items.isEmpty()) {
            sb.append("]");
            return;
        }
        sb.append("\n");
        for (int i = 0; i < items.size(); i++) {
            sb.append(indent).append(items.get(i));
            if (i < items.size() - 1) sb.append(",");
            sb.append("\n");
        }
        sb.append(indent, 0, indent.length() - 2).append("]");
    }

    private static String ruleId(Finding f) {
        return f.ruleId() != null ? f.ruleId() : f.validatorName();
    }

    static String level(Severity severity) {
        return switch (severity) {
            case ERROR -> "error";
            case WARNING -> "warning";
            case INFO -> "note";
        };
    }

    // paths are stored relative to the module, sarif wants them relative to the repo/reactor root
    static String artifactUri(String moduleRelativePath, File projectRoot, File sourceRoot) {
        Path absolute = projectRoot.toPath().toAbsolutePath().normalize().resolve(moduleRelativePath).normalize();
        Path base = sourceRoot.toPath().toAbsolutePath().normalize();
        String relative = absolute.startsWith(base)
                ? base.relativize(absolute).toString()
                : absolute.toString();
        return encodePath(relative.replace(File.separatorChar, '/').replace('\\', '/'));
    }

    private static String encodePath(String path) {
        try {
            return new URI(null, null, path, null).getRawPath();
        } catch (URISyntaxException e) {
            return path;
        }
    }

    private static String directoryUri(File dir) {
        String uri = dir.toPath().toAbsolutePath().normalize().toUri().toString();
        return uri.endsWith("/") ? uri : uri + "/";
    }
}
