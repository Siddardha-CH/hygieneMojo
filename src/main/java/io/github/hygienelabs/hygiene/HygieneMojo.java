package io.github.hygienelabs.hygiene;

import io.github.hygienelabs.hygiene.model.Finding;
import io.github.hygienelabs.hygiene.model.FindingLocation;
import io.github.hygienelabs.hygiene.model.HygieneConfiguration;
import io.github.hygienelabs.hygiene.model.PolicyProfile;
import io.github.hygienelabs.hygiene.model.ProfileOverrides;
import io.github.hygienelabs.hygiene.model.Severity;
import io.github.hygienelabs.hygiene.model.ValidationContext;
import io.github.hygienelabs.hygiene.model.Waiver;
import io.github.hygienelabs.hygiene.report.HygieneReport;
import io.github.hygienelabs.hygiene.report.HygieneReportWriter;
import io.github.hygienelabs.hygiene.report.ReactorFindings;
import io.github.hygienelabs.hygiene.report.SarifReportWriter;
import io.github.hygienelabs.hygiene.spi.HygieneRule;
import io.github.hygienelabs.hygiene.validator.AgentConfigValidator;
import io.github.hygienelabs.hygiene.validator.CommitHistoryValidator;
import io.github.hygienelabs.hygiene.validator.ConventionalCommitValidator;
import io.github.hygienelabs.hygiene.validator.DependencyVersionPinningValidator;
import io.github.hygienelabs.hygiene.validator.DuplicateDependencyValidator;
import io.github.hygienelabs.hygiene.validator.FileExistenceValidator;
import io.github.hygienelabs.hygiene.validator.GitDiff;
import io.github.hygienelabs.hygiene.validator.GitignoreValidator;
import io.github.hygienelabs.hygiene.validator.HardcodedSecretValidator;
import io.github.hygienelabs.hygiene.validator.HiddenCharacterValidator;
import io.github.hygienelabs.hygiene.validator.HygieneValidator;
import io.github.hygienelabs.hygiene.validator.JavaVersionConsistencyValidator;
import io.github.hygienelabs.hygiene.validator.LargeFileValidator;
import io.github.hygienelabs.hygiene.validator.LicenseComplianceValidator;
import io.github.hygienelabs.hygiene.validator.MergeConflictValidator;
import io.github.hygienelabs.hygiene.validator.MigrationValidator;
import io.github.hygienelabs.hygiene.validator.PluginVersionPinningValidator;
import io.github.hygienelabs.hygiene.validator.ReadmeVersionValidator;
import io.github.hygienelabs.hygiene.validator.SbomExistenceValidator;
import io.github.hygienelabs.hygiene.validator.SensitiveFileValidator;
import io.github.hygienelabs.hygiene.validator.SnapshotDependencyValidator;
import io.github.hygienelabs.hygiene.validator.SystemOutValidator;
import io.github.hygienelabs.hygiene.validator.TodoCommentValidator;
import io.github.hygienelabs.hygiene.validator.ValidationScope;
import io.github.hygienelabs.hygiene.validator.ValidatorFileUtils;
import io.github.hygienelabs.hygiene.validator.VulnerabilityCheckValidator;
import org.apache.maven.execution.MavenSession;
import org.apache.maven.plugin.AbstractMojo;
import org.apache.maven.plugin.MojoExecution;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.plugin.MojoFailureException;
import org.apache.maven.plugin.descriptor.PluginDescriptor;
import org.apache.maven.plugins.annotations.LifecyclePhase;
import org.apache.maven.plugins.annotations.Mojo;
import org.apache.maven.plugins.annotations.Parameter;
import org.apache.maven.project.MavenProject;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.net.URLConnection;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.ServiceConfigurationError;
import java.util.ServiceLoader;
import java.util.Set;

@Mojo(name = "check", defaultPhase = LifecyclePhase.VALIDATE, threadSafe = true)
public class HygieneMojo extends AbstractMojo {
    private static final String DEFAULT_WAIVER_FILE = "hygiene-waivers.json";

    // the findings of these depend on nothing but the line they point at. a pom finding can be caused
    // by a change somewhere else, a property for example, so those count for the whole file
    private static final Set<String> LINE_RULES = Set.of(
            "HM-SEC-001", "HM-SEC-002", "HM-SRC-001", "HM-SRC-002", "HM-SRC-004");

    // a vulnerability can be published against a pom nobody touched, HM-SRC-003 summarizes the whole project,
    // and the others compare with the branch themselves
    private static final Set<String> NOT_BASELINED = Set.of(
            "HM-VLN-001", "HM-SEC-004", "HM-SRC-003", "HM-DB-001", "HM-DB-002", "HM-DB-003");

    private static final String SKIPPED_CHECKS_WARNED = "hygiene.repositoryChecksSkippedWarned";
    private static final String DEFAULT_PLUGIN_KEY = "io.github.hygienelabs:hygiene-maven-plugin";
    // the names before 0.8.0. maven forwards the old groupId, but a pom that uses it still says the old one
    private static final String OLD_PLUGIN_KEY = "io.github.abhinandanjoshii:hygiene-maven-plugin";
    private static final String OLD_RULES = "META-INF/services/io.github.abhinandanjoshii.hygiene.spi.HygieneRule";

    @Parameter(defaultValue = "${project}", readonly = true, required = true)
    private MavenProject project;

    @Parameter(defaultValue = "${session}", readonly = true)
    private MavenSession session;

    @Parameter(defaultValue = "${plugin}", readonly = true)
    private PluginDescriptor plugin;

    @Parameter(defaultValue = "${mojoExecution}", readonly = true)
    private MojoExecution mojoExecution;

    @Parameter(defaultValue = "${project.build.directory}", readonly = true)
    private File buildDirectory;

    @Parameter(property = "hygiene.maxFileSizeMb", defaultValue = "10")
    private int maxFileSizeMb;

    @Parameter(property = "hygiene.failOnError", defaultValue = "true")
    private boolean failOnError;

    @Parameter(property = "hygiene.failOnWarning", defaultValue = "false")
    private boolean failOnWarning;

    @Parameter(property = "hygiene.skip", defaultValue = "false")
    private boolean skip;

    @Parameter(property = "hygiene.generateReport", defaultValue = "true")
    private boolean generateReport;

    @Parameter(property = "hygiene.generateSarif", defaultValue = "true")
    private boolean generateSarif;

    @Parameter(property = "hygiene.todoThreshold", defaultValue = "20")
    private int todoThreshold;

    @Parameter
    private List<String> additionalScannedExtensions = new ArrayList<>();

    @Parameter
    private List<String> additionalSensitiveFilenames = new ArrayList<>();

    @Parameter
    private List<String> additionalSensitiveExtensions = new ArrayList<>();

    @Parameter
    private List<String> readmeCandidates = new ArrayList<>();

    @Parameter
    private List<String> licenseCandidates = new ArrayList<>();

    @Parameter
    private List<String> additionalSkipDirectories = new ArrayList<>();

    @Parameter
    private List<String> additionalRequiredGitignorePatterns = new ArrayList<>();

    @Parameter(property = "hygiene.validateCommits", defaultValue = "false")
    private boolean validateCommits;

    @Parameter(property = "hygiene.commitCheckCount", defaultValue = "20")
    private int commitCheckCount;

    @Parameter
    private List<String> allowedCommitTypes = new ArrayList<>();

    @Parameter(property = "hygiene.entropyDetection", defaultValue = "true")
    private boolean entropyDetection;

    @Parameter(property = "hygiene.entropyThreshold", defaultValue = "4.5")
    private double entropyThreshold;

    @Parameter(property = "hygiene.enableSpiRules", defaultValue = "true")
    private boolean enableSpiRules;

    @Parameter(property = "hygiene.validateLicenses", defaultValue = "false")
    private boolean validateLicenses;

    @Parameter
    private List<String> allowedLicenses = new ArrayList<>();

    @Parameter
    private List<String> deniedLicenses = new ArrayList<>();

    @Parameter(property = "hygiene.checkVulnerabilities", defaultValue = "false")
    private boolean checkVulnerabilities;

    @Parameter(property = "hygiene.osvApiUrl", defaultValue = "https://api.osv.dev")
    private String osvApiUrl;

    @Parameter(property = "hygiene.osvTimeoutSeconds", defaultValue = "30")
    private int osvTimeoutSeconds;

    @Parameter(property = "hygiene.baseline", defaultValue = "false")
    private boolean baseline;

    @Parameter(property = "hygiene.baselineBranch", defaultValue = "main")
    private String baselineBranch;

    @Parameter(property = "hygiene.profile", defaultValue = "DEFAULT")
    private String profile;

    @Parameter(property = "hygiene.validateSbom", defaultValue = "false")
    private boolean validateSbom;

    @Parameter(property = "hygiene.checkSystemOut", defaultValue = "false")
    private boolean checkSystemOut;

    @Parameter(property = "hygiene.checkTodos", defaultValue = "false")
    private boolean checkTodos;

    @Parameter(property = "hygiene.disabledRules")
    private List<String> disabledRules = new ArrayList<>();

    @Parameter(property = "hygiene.waiverFile", defaultValue = DEFAULT_WAIVER_FILE)
    private String waiverFile;

    @Parameter(property = "hygiene.scanCommitHistory", defaultValue = "false")
    private boolean scanCommitHistory;

    @Parameter(property = "hygiene.checkMigrations", defaultValue = "false")
    private boolean checkMigrations;

    @Parameter(property = "hygiene.migrationPath", defaultValue = "db/migration")
    private String migrationPath;

    @Override
    public void execute() throws MojoExecutionException, MojoFailureException {
        if (skip) {
            getLog().info("HygieneMojo: skipping (hygiene.skip=true)");
            return;
        }

        ValidationContext context = buildContext();
        List<Waiver> waivers = readWaivers();
        if (session != null) {
            warnWhenRepositoryChecksAreSkipped(session.getProjects(),
                    mojoExecution != null && mojoExecution.getSource() == MojoExecution.Source.CLI);
        }

        List<Finding> allFindings = runValidators(context);
        if (enableSpiRules) {
            allFindings.addAll(runSpiRules(context));
        }
        allFindings = removeDisabledRules(allFindings, context);
        allFindings = applyBaseline(allFindings, context);
        allFindings = applyWaivers(allFindings, waivers, LocalDate.now(ZoneOffset.UTC));
        allFindings = ProfileOverrides.apply(allFindings, context.getConfiguration().getProfile());
        printReport(allFindings);

        if (generateReport) {
            HygieneReport report = new HygieneReport(
                    project.getGroupId(),
                    project.getArtifactId(),
                    project.getVersion(),
                    Instant.now(),
                    allFindings,
                    failOnWarning
            );
            HygieneReportWriter.write(report, buildDirectory, getLog());
        }

        if (generateSarif) {
            writeSarif(allFindings);
        }

        enforcePolicy(allFindings);
    }

    private void writeSarif(List<Finding> findings) {
        // the root module only, null when it isn't part of the build, for example with -pl
        MavenProject root = session == null || session.getProjects().size() < 2 ? null
                : session.getProjects().stream().filter(MavenProject::isExecutionRoot).findFirst().orElse(null);

        if (root == null || !project.equals(root)) {
            SarifReportWriter.write(findings, pluginVersion(), buildDirectory, project.getBasedir(), sourceRoot(), getLog());
        }
        if (root == null) return;

        // rewritten after every module, so it is complete even when a later one fails the build
        synchronized (root) {
            List<Finding> all = ReactorFindings.add(root, session.getProjects().indexOf(project), findings,
                    project.getBasedir(), sourceRoot());
            // quiet when this module is clean, even if an earlier module had findings
            SarifReportWriter.write(all, pluginVersion(), new File(root.getBuild().getDirectory()),
                    sourceRoot(), sourceRoot(), getLog(), findings.isEmpty());
        }
    }

    private List<Waiver> readWaivers() throws MojoExecutionException {
        File file = new File(waiverFile);
        if (!file.isAbsolute()) file = new File(sourceRoot(), waiverFile);
        if (!file.isFile() && waiverFile.equals(DEFAULT_WAIVER_FILE)) return List.of();
        try {
            return Waiver.read(file);
        } catch (IllegalArgumentException e) {
            throw new MojoExecutionException("HygieneMojo: invalid configuration: " + e.getMessage(), e);
        }
    }

    private ValidationContext buildContext() throws MojoExecutionException {
        try {
            return ValidationContext.builder()
                    .project(project)
                    .maxFileSizeMb(maxFileSizeMb)
                    .configuration(buildConfiguration())
                    .executionRoot(project.isExecutionRoot())
                    .localRepositoryDir(localRepositoryDir())
                    .reactorProjects(session != null ? session.getAllProjects() : List.of())
                    .offline(session != null && session.isOffline())
                    .build();
        } catch (IllegalArgumentException e) {
            throw new MojoExecutionException("HygieneMojo: invalid configuration: " + e.getMessage(), e);
        }
    }

    private String pluginVersion() {
        return plugin != null ? plugin.getVersion() : "unknown";
    }

    // the reactor root, which is the repo root when maven runs from the top in ci
    private File sourceRoot() {
        if (session != null && session.getExecutionRootDirectory() != null) {
            return new File(session.getExecutionRootDirectory());
        }
        return project.getBasedir();
    }

    private File localRepositoryDir() {
        if (session == null || session.getLocalRepository() == null) return null;
        return new File(session.getLocalRepository().getBasedir());
    }

    private HygieneConfiguration buildConfiguration() {
        HygieneConfiguration cfg = new HygieneConfiguration();
        cfg.setAdditionalScannedExtensions(additionalScannedExtensions);
        cfg.setAdditionalSensitiveFilenames(additionalSensitiveFilenames);
        cfg.setAdditionalSensitiveExtensions(additionalSensitiveExtensions);
        cfg.setReadmeCandidates(readmeCandidates);
        cfg.setLicenseCandidates(licenseCandidates);
        cfg.setAdditionalSkipDirectories(additionalSkipDirectories);
        cfg.setAdditionalRequiredGitignorePatterns(additionalRequiredGitignorePatterns);
        cfg.setTodoThreshold(todoThreshold);
        cfg.setValidateCommits(validateCommits);
        cfg.setCommitCheckCount(commitCheckCount);
        cfg.setAllowedCommitTypes(allowedCommitTypes);
        cfg.setEntropyDetection(entropyDetection);
        cfg.setEntropyThreshold(entropyThreshold);
        cfg.setValidateLicenses(validateLicenses);
        cfg.setAllowedLicenses(allowedLicenses);
        cfg.setDeniedLicenses(deniedLicenses);
        cfg.setCheckVulnerabilities(checkVulnerabilities);
        cfg.setOsvApiUrl(osvApiUrl);
        cfg.setOsvTimeoutSeconds(osvTimeoutSeconds);
        cfg.setBaseline(baseline);
        cfg.setBaselineBranch(baselineBranch);
        cfg.setProfile(PolicyProfile.parse(profile));
        cfg.setValidateSbom(validateSbom);
        cfg.setCheckSystemOut(checkSystemOut);
        cfg.setCheckTodos(checkTodos);
        cfg.setDisabledRules(disabledRules);
        cfg.setScanCommitHistory(scanCommitHistory);
        cfg.setCheckMigrations(checkMigrations);
        cfg.setMigrationPath(migrationPath);
        return cfg;
    }

    List<HygieneValidator> buildValidators() {
        return List.of(
                new FileExistenceValidator(),
                new SnapshotDependencyValidator(),
                new DependencyVersionPinningValidator(),
                new DuplicateDependencyValidator(),
                new PluginVersionPinningValidator(),
                new JavaVersionConsistencyValidator(),
                new LargeFileValidator(),
                new MergeConflictValidator(),
                new HardcodedSecretValidator(),
                new SensitiveFileValidator(),
                new GitignoreValidator(),
                new SystemOutValidator(),
                new TodoCommentValidator(),
                new ConventionalCommitValidator(),
                new LicenseComplianceValidator(),
                new VulnerabilityCheckValidator(),
                new SbomExistenceValidator(),
                new CommitHistoryValidator(),
                new MigrationValidator(),
                new HiddenCharacterValidator(),
                new AgentConfigValidator(),
                new ReadmeVersionValidator()
        );
    }

    // the repository-wide checks run only in the project maven was started from. when that one is not
    // part of the build or doesn't use the plugin, nobody runs them, so say it once per build
    void warnWhenRepositoryChecksAreSkipped(List<MavenProject> buildProjects, boolean fromCommandLine) {
        if (project.isExecutionRoot() || buildProjects.isEmpty()) return;
        String reason = repositoryChecksSkippedReason(buildProjects, pluginKey(), fromCommandLine);
        if (reason == null) return;

        MavenProject first = buildProjects.get(0);
        synchronized (first) {
            if (first.getContextValue(SKIPPED_CHECKS_WARNED) != null) return;
            first.setContextValue(SKIPPED_CHECKS_WARNED, Boolean.TRUE);
        }
        getLog().warn("HygieneMojo: secrets, sensitive files, .gitignore and the other repository-wide checks"
                + " did not run in this build, because " + reason + ". They run in the project Maven is started"
                + " from: run Maven from the repository root without -pl or -rf, and declare the plugin in that pom.");
    }

    // null when a project of the build runs the repository-wide checks
    static String repositoryChecksSkippedReason(List<MavenProject> buildProjects, String pluginKey,
                                                boolean fromCommandLine) {
        MavenProject root = buildProjects.stream().filter(MavenProject::isExecutionRoot).findFirst().orElse(null);
        if (root == null) return "the project Maven was started from is not part of it, for example with -pl or -rf";
        // a goal on the command line runs in every project of the build
        if (fromCommandLine) return null;
        boolean usesPlugin = root.getBuildPlugins().stream()
                .map(p -> p.getGroupId() + ":" + p.getArtifactId())
                .anyMatch(key -> key.equals(pluginKey) || key.equals(OLD_PLUGIN_KEY));
        return usesPlugin ? null : root.getArtifactId() + ", the project Maven was started from, doesn't use the plugin";
    }

    private String pluginKey() {
        return plugin != null ? plugin.getGroupId() + ":" + plugin.getArtifactId() : DEFAULT_PLUGIN_KEY;
    }

    List<Finding> runValidators(ValidationContext context) {
        List<Finding> all = new ArrayList<>();
        for (HygieneValidator validator : buildValidators()) {
            if (validator.scope() == ValidationScope.ROOT_ONLY && !context.isExecutionRoot()) {
                getLog().debug("HygieneMojo: skipping " + validator.getClass().getSimpleName()
                        + " in module, it runs once at the reactor root");
                continue;
            }
            try {
                all.addAll(validator.validate(context));
            } catch (Exception e) {
                getLog().error("Validator '" + validator.getClass().getSimpleName()
                        + "' threw an unexpected exception: " + e.getMessage(), e);
            }
        }
        return all;
    }

    List<Finding> runSpiRules(ValidationContext context) {
        List<Finding> all = new ArrayList<>();
        int rules = 0;
        // the plugin realm holds the <dependencies> declared on the plugin, the context loader may not
        ClassLoader loader = HygieneRule.class.getClassLoader();
        reportOldRules(loader);
        Iterator<HygieneRule> it = ServiceLoader.load(HygieneRule.class, loader).iterator();
        while (true) {
            HygieneRule rule;
            try {
                if (!it.hasNext()) break;
                rule = it.next();
            } catch (ServiceConfigurationError e) {
                getLog().error("HygieneMojo: could not load an SPI rule: " + e.getMessage(), e);
                continue;
            }
            rules++;
            all.addAll(runSpiRule(rule, context));
        }
        if (rules > 0) {
            getLog().info("HygieneMojo: " + all.size() + " finding(s) from " + rules + " SPI rule(s)");
        }
        return all;
    }

    // a rule built before 0.8.0 is registered under the old package. the ServiceLoader doesn't look there,
    // so without this nobody would notice that the rule stopped running
    void reportOldRules(ClassLoader loader) {
        try {
            for (URL file : Collections.list(loader.getResources(OLD_RULES))) {
                URLConnection connection = file.openConnection();
                // a cached jar stays open, and windows can't replace it then
                connection.setUseCaches(false);
                try (InputStream in = connection.getInputStream()) {
                    new String(in.readAllBytes(), StandardCharsets.UTF_8).lines()
                            .map(line -> line.replaceFirst("#.*", "").strip())
                            .filter(rule -> !rule.isEmpty())
                            .forEach(rule -> getLog().error("HygieneMojo: the custom rule " + rule + " did not run, it was"
                                    + " built for a version before 0.8.0. Change its imports and its file in"
                                    + " META-INF/services from io.github.abhinandanjoshii to io.github.hygienelabs,"
                                    + " and build it again."));
                }
            }
        } catch (IOException e) {
            getLog().warn("HygieneMojo: could not look for custom rules of an older version: " + e.getMessage());
        }
    }

    private List<Finding> runSpiRule(HygieneRule rule, ValidationContext context) {
        try {
            if (rule.scope() == ValidationScope.ROOT_ONLY && !context.isExecutionRoot()) {
                getLog().debug("HygieneMojo: skipping SPI rule " + rule.ruleId()
                        + " in module, it runs once at the reactor root");
                return List.of();
            }
            List<Finding> findings = rule.evaluate(context);
            if (findings == null) return List.of();
            return findings.stream()
                    .map(f -> new Finding(f.severity(), rule.displayName(), f.message(),
                            f.ruleId() != null ? f.ruleId() : rule.ruleId(), f.location()))
                    .toList();
        } catch (Exception | LinkageError e) {
            // a rule compiled against another plugin version surfaces as a linkage error
            getLog().error("SPI rule '" + rule.getClass().getName()
                    + "' threw an unexpected exception: " + e.getMessage(), e);
            return List.of();
        }
    }

    List<Finding> removeDisabledRules(List<Finding> findings, ValidationContext context) {
        Set<String> disabled = context.getConfiguration().getDisabledRules();
        if (disabled.isEmpty()) return findings;

        if (context.isExecutionRoot()) {
            getLog().info("HygieneMojo: disabled rules: " + String.join(", ", disabled));
            for (String id : disabled) {
                if (id.startsWith("HM-") && !SarifReportWriter.isBuiltInRule(id)) {
                    getLog().warn("HygieneMojo: disabledRules contains '" + id + "', there is no such rule");
                }
            }
        }
        return findings.stream()
                .filter(f -> f.ruleId() == null || !disabled.contains(f.ruleId().toUpperCase(Locale.ROOT)))
                .toList();
    }

    List<Finding> applyBaseline(List<Finding> findings, ValidationContext context) {
        HygieneConfiguration cfg = context.getConfiguration();
        if (!cfg.isBaseline()) return findings;

        Optional<GitDiff.Changes> changed = GitDiff.changes(context.getProjectRoot(), cfg.getBaselineBranch());
        if (changed.isEmpty()) {
            getLog().warn("HygieneMojo: baseline mode could not compare with '" + cfg.getBaselineBranch()
                    + "', reporting all findings (is the branch fetched? CI checkouts are often shallow)");
            return findings;
        }

        Path root = realPath(context.getProjectRoot());
        List<Finding> kept = findings.stream().filter(f -> isNew(f, root, changed.get())).toList();
        getLog().info("HygieneMojo: baseline mode, " + changed.get().files().size() + " file(s) changed vs "
                + cfg.getBaselineBranch() + ", " + (findings.size() - kept.size())
                + " finding(s) in unchanged code suppressed");
        return kept;
    }

    private static boolean isNew(Finding f, Path root, GitDiff.Changes changed) {
        FindingLocation loc = f.location();
        if (loc == null || NOT_BASELINED.contains(f.ruleId())) return true;

        Path file = root.resolve(loc.filePath()).normalize();
        return loc.hasRegion() && LINE_RULES.contains(f.ruleId())
                ? changed.contains(file, loc.startLine(), loc.endLine())
                : changed.contains(file);
    }

    List<Finding> applyWaivers(List<Finding> findings, List<Waiver> waivers, LocalDate today) {
        if (waivers.isEmpty()) return findings;

        List<Finding> kept = new ArrayList<>();
        for (Finding f : findings) {
            String path = f.location() == null ? null : ValidatorFileUtils.relativePath(
                    sourceRoot(), new File(project.getBasedir(), f.location().filePath()));
            List<Waiver> matching = waivers.stream().filter(w -> w.covers(f, path)).toList();
            Optional<Waiver> valid = matching.stream().filter(w -> !w.isExpired(today)).findFirst();

            if (valid.isPresent()) {
                getLog().info("HygieneMojo: waived until " + valid.get().expires() + " (" + valid.get().reason() + "): "
                        + f.toLogLine());
            } else if (!matching.isEmpty()) {
                Waiver expired = matching.get(0);
                kept.add(new Finding(f.severity(), f.validatorName(), f.message() + " (the waiver for this expired on "
                        + expired.expires() + ": " + expired.reason() + ")", f.ruleId(), f.location()));
            } else {
                kept.add(f);
            }
        }
        return kept;
    }

    // git reports resolved paths, so symlinks such as /tmp on macos must be resolved here too
    private static Path realPath(File dir) {
        try {
            return dir.toPath().toRealPath();
        } catch (IOException e) {
            return dir.toPath().toAbsolutePath().normalize();
        }
    }

    private void printReport(List<Finding> findings) {
        if (findings.isEmpty()) {
            getLog().info("HygieneMojo: all checks passed");
            return;
        }
        getLog().info("");
        getLog().info("──────────────────────────────────────────");
        getLog().info("  HygieneMojo Report");
        getLog().info("──────────────────────────────────────────");

        for (Finding f : findings) {
            switch (f.severity()) {
                case INFO    -> getLog().info("  "  + f.toLogLine());
                case WARNING -> getLog().warn("  "  + f.toLogLine());
                case ERROR   -> getLog().error("  " + f.toLogLine());
            }
        }

        long errors   = findings.stream().filter(f -> f.severity() == Severity.ERROR).count();
        long warnings = findings.stream().filter(f -> f.severity() == Severity.WARNING).count();
        long infos    = findings.stream().filter(f -> f.severity() == Severity.INFO).count();

        getLog().info("──────────────────────────────────────────");
        getLog().info(String.format("  Summary: %d error(s)  %d warning(s)  %d info(s)",
                errors, warnings, infos));
        getLog().info("──────────────────────────────────────────");
        getLog().info("");
    }

    private void enforcePolicy(List<Finding> findings) throws MojoFailureException {
        boolean hasErrors   = findings.stream().anyMatch(f -> f.severity() == Severity.ERROR);
        boolean hasWarnings = findings.stream().anyMatch(f -> f.severity() == Severity.WARNING);

        if (failOnError && hasErrors) {
            throw new MojoFailureException(
                    "HygieneMojo: build failed — ERROR-level hygiene violations detected. "
                            + "Review the findings above and resolve them before releasing."
            );
        }
        if (failOnWarning && hasWarnings) {
            throw new MojoFailureException(
                    "HygieneMojo: build failed — WARNING-level hygiene violations detected "
                            + "(failOnWarning=true). Review the findings above."
            );
        }
    }
}
