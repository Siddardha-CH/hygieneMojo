package io.github.hygienelabs.hygiene.validator;

import io.github.hygienelabs.hygiene.model.Finding;
import io.github.hygienelabs.hygiene.model.FindingLocation;
import io.github.hygienelabs.hygiene.model.HygieneConfiguration;
import io.github.hygienelabs.hygiene.model.Severity;
import io.github.hygienelabs.hygiene.model.ValidationContext;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

public final class HardcodedSecretValidator implements HygieneValidator {

    static final String RULE_ID = "HM-SEC-001";
    static final String ENTROPY_RULE_ID = "HM-SEC-002";

    // calls that fetch a value, the names in them can be long enough to look random
    private static final List<String> LOOKUPS = List.of("@Value", "System.getenv", "System.getProperty");

    // uses: action@<commit> and FROM image@sha256:<digest>, pinning is good practice
    private static final Pattern PIN = Pattern.compile("@(sha256:)?[0-9a-f]{40,64}\\b");
    private static final Pattern CHECKSUM_KEY = Pattern.compile("(?i)^[^=:]*(sha-?(1|256|384|512)|checksum)[^=:]*[=:]");
    // strip host/path of urls before assignedValue so standalone urls and : in https: stay intact;
    // keep https:, leave user:token@host alone, and stop at query/fragment/delimiters
    private static final Pattern URL_PREFIX =
            Pattern.compile("(?<=https?:)//(?![^/\\s\"'<>?#]*@)[^\\s\"'<>?#;,]+");

    private static final Set<String> DEFAULT_SCANNED_EXTENSIONS = Set.of(
            ".java", ".kt", ".kts", ".xml", ".yml", ".yaml", ".properties",
            ".json", ".env", ".config", ".conf", ".ini", ".gradle", ".sh",
            ".tf", ".tfvars", ".toml", ".py", ".js", ".ts", ".go",
            ".tsx", ".jsx", ".mjs", ".cjs", ".vue", ".groovy", ".ps1", ".scala",
            ".sql", ".bat", ".cmd", ".mk"
    );

    // ''' starts a text block there too, but not in Java or Kotlin
    private static final Set<String> SINGLE_QUOTE_BLOCK_EXTENSIONS = Set.of(".groovy", ".gradle", ".py", ".toml");
    // """ starts a text block in these; other languages do not have one
    private static final Set<String> TRIPLE_QUOTE_BLOCK_EXTENSIONS = Set.of(".java", ".kt", ".kts", ".scala");
    // # starts a comment there, // does not
    private static final Set<String> HASH_COMMENT_EXTENSIONS = Set.of(".py", ".toml", ".ps1");

    // .env.example and the like are committed on purpose
    private static final Set<String> ENV_TEMPLATES = Set.of(".example", ".sample", ".template", ".dist");

    @Override
    public ValidationScope scope() {
        return ValidationScope.ROOT_ONLY;
    }

    @Override
    public List<Finding> validate(ValidationContext context) {
        List<Finding> findings = new ArrayList<>();
        for (String path : RepositoryFiles.list(context)) {
            if (isScanned(path, context.getConfiguration())) scanFile(context, path, findings);
        }
        return List.copyOf(findings);
    }

    static boolean isScanned(String path, HygieneConfiguration cfg) {
        // test fixtures are full of fake credentials, too noisy to scan
        if (RepositoryFiles.isTestSource(path)) return false;

        String name = ValidatorFileUtils.fileName(path);
        if (name.startsWith(".env.")) return !ValidatorFileUtils.hasExtension(name, ENV_TEMPLATES);
        return name.equals(".npmrc") || isDockerfile(name) || name.equals("Jenkinsfile") || isMakefile(name)
                || ValidatorFileUtils.hasExtension(name,
                HygieneConfiguration.merge(DEFAULT_SCANNED_EXTENSIONS, cfg.getAdditionalScannedExtensions()));
    }

    private static boolean isMakefile(String name) {
        return name.equals("Makefile") || name.equals("makefile") || name.equals("GNUmakefile");
    }

    private static boolean isDockerfile(String name) {
        return name.equals("Dockerfile") || name.startsWith("Dockerfile.") || name.endsWith(".Dockerfile");
    }

    private void scanFile(ValidationContext context, String path, List<Finding> findings) {
        File file = new File(context.getProjectRoot(), path);
        List<String> lines = RepositoryFiles.readLines(context, path);
        HygieneConfiguration cfg = context.getConfiguration();
        String name = file.getName();
        boolean entropy = cfg.isEntropyDetection() && hasReadableValues(name);
        boolean code = SecretPatterns.isCode(name);
        List<String> delimiters = textBlockDelimiters(name);
        String openBlock = null;

        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            boolean textBlockLine = openBlock != null;
            if (code) openBlock = openBlockAfter(name, delimiters, line, openBlock);

            String next = i + 1 < lines.size() ? lines.get(i + 1) : "";
            String match = SecretPatterns.match(path, line, next, textBlockLine);
            if (match != null) {
                findings.add(Finding.of(
                        Severity.ERROR,
                        getClass().getSimpleName(),
                        "Potential hardcoded secret at "
                                + file.getAbsolutePath() + ":" + (i + 1)
                                + " — matched pattern: " + match,
                        RULE_ID,
                        FindingLocation.at(path, i + 1)
                ));
            } else if (entropy && canHoldRandomSecret(name, line.trim())) {
                checkEntropy(file, path, name, i + 1, line.trim(), textBlockLine, cfg.getEntropyThreshold(), findings);
            }
        }
    }

    // only languages that have text blocks; in JS, Go, Terraform and the like """ is not a string start
    private static List<String> textBlockDelimiters(String name) {
        if (name.equals("Jenkinsfile") || ValidatorFileUtils.hasExtension(name, SINGLE_QUOTE_BLOCK_EXTENSIONS)) {
            return List.of("\"\"\"", "'''");
        }
        if (ValidatorFileUtils.hasExtension(name, TRIPLE_QUOTE_BLOCK_EXTENSIONS)) {
            return List.of("\"\"\"");
        }
        return List.of();
    }

    // the delimiter of the text block that is still open at the end of the line, null when there is none;
    // a delimiter in a comment or in a normal string does not count
    static String openBlockAfter(String name, List<String> delimiters, String line, String openBlock) {
        if (openBlock == null && SecretPatterns.isComment(name, line.trim())) return null;
        boolean hashComments = ValidatorFileUtils.hasExtension(name, HASH_COMMENT_EXTENSIONS);
        String open = openBlock;
        int i = 0;
        while (i < line.length()) {
            if (open != null) {
                int end = line.indexOf(open, i);
                if (end < 0) return open;
                i = end + open.length();
                open = null;
                continue;
            }
            String delimiter = delimiterAt(delimiters, line, i);
            char c = line.charAt(i);
            if (delimiter != null) {
                open = delimiter;
                i += delimiter.length();
            } else if (c == '"' || c == '\'') {
                i = endOfString(line, i);
            } else if (line.startsWith("/*", i)) {
                int end = line.indexOf("*/", i + 2);
                if (end < 0) return null;
                i = end + 2;
            } else if (hashComments ? c == '#' : line.startsWith("//", i)) {
                return null;
            } else {
                i++;
            }
        }
        return open;
    }

    private static String delimiterAt(List<String> delimiters, String line, int i) {
        for (String delimiter : delimiters) {
            if (line.startsWith(delimiter, i)) return delimiter;
        }
        return null;
    }

    // the index after the closing quote, or the end of the line when the string is not closed on it
    private static int endOfString(String line, int start) {
        char quote = line.charAt(start);
        for (int i = start + 1; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '\\') i++;
            else if (c == quote) return i + 1;
        }
        return line.length();
    }

    // lockfiles are full of hashes, scripts for the browser of embedded data, and SQL seed files of ids and hashes
    private static boolean hasReadableValues(String name) {
        return !name.endsWith("-lock.json") && !name.equals("npm-shrinkwrap.json")
                && !ValidatorFileUtils.hasExtension(name, ValidatorFileUtils.SCRIPT_EXTENSIONS)
                && !name.endsWith(".vue") && !ValidatorFileUtils.hasExtension(name, Set.of(".sql"));
    }

    private static boolean canHoldRandomSecret(String fileName, String line) {
        return !SecretPatterns.isComment(fileName, line)
                && !SecretPatterns.isPlaceholder(line)
                && LOOKUPS.stream().noneMatch(line::contains)
                && !PIN.matcher(line).find()
                && !CHECKSUM_KEY.matcher(line).find();
    }

    private void checkEntropy(File file, String relative, String fileName, int lineNo, String line,
                              boolean textBlockLine, double threshold, List<Finding> findings) {
        if (SecretPatterns.isCode(fileName) && !textBlockLine) line = stripTrailingComment(fileName, line);
        line = URL_PREFIX.matcher(line).replaceAll(" ");
        String value = assignedValue(line);
        if (value == null) return;

        List<String> candidates = new ArrayList<>(EntropyUtils.findHighEntropyBase64(value, threshold));
        candidates.addAll(EntropyUtils.findHighEntropyHex(value, threshold));
        if (candidates.isEmpty()) return;

        double max = candidates.stream().mapToDouble(EntropyUtils::shannonEntropy).max().orElse(0);
        findings.add(Finding.of(
                Severity.WARNING,
                getClass().getSimpleName(),
                "High-entropy string at " + file.getAbsolutePath() + ":" + lineNo
                        + String.format(Locale.ROOT, " (%.2f bits/char)", max)
                        + " — possible hardcoded secret.",
                ENTROPY_RULE_ID,
                FindingLocation.at(relative, lineNo)
        ));
    }

    private static String stripTrailingComment(String fileName, String value) {
        boolean hashComments = ValidatorFileUtils.hasExtension(fileName, HASH_COMMENT_EXTENSIONS);
        int i = 0;
        while (i < value.length()) {
            char c = value.charAt(i);
            if (c == '"' || c == '\'') {
                i = endOfString(value, i);
            } else if (hashComments ? c == '#' : value.startsWith("//", i)) {
                return value.substring(0, i);
            } else {
                i++;
            }
        }
        return value;
    }

    // only the right-hand side of key=value / key: value, so the key name doesn't skew entropy
    static String assignedValue(String line) {
        int eq = line.indexOf('=');
        int colon = line.indexOf(':');
        int idx = eq < 0 ? colon : (colon < 0 ? eq : Math.min(eq, colon));
        if (idx < 0 || idx == line.length() - 1) return null;
        return line.substring(idx + 1);
    }
}
