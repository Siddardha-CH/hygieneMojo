package io.github.hygienelabs.hygiene.validator;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

// decides whether one line holds a credential, and what kind. the credential itself is never returned
final class SecretPatterns {

    // recognizable on their own, whatever they are assigned to. searching for a fixed text first is much
    // faster than the pattern
    private static final List<Token> TOKENS = List.of(
            // a temporary key id, unlike AKIA the prefix is also the start of ordinary words
            new Token("AWS access key ID", List.of("AKIA", "ASIA"),
                    "(?<![A-Za-z0-9])(?:AKIA|ASIA(?=[A-Z]*[0-9]))[0-9A-Z]{16}(?![A-Za-z0-9])"),
            new Token("GitHub token", List.of("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
                    "(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60})"),
            new Token("GitLab token", List.of("glpat-"), "(?<![A-Za-z0-9])glpat-[A-Za-z0-9_-]{20}"),
            new Token("Slack token", List.of("xox"), "(?<![A-Za-z0-9])xox[abeoprs]-[A-Za-z0-9-]{20,}"),
            new Token("Stripe live key", List.of("k_live_"), "(?<![A-Za-z0-9])[rs]k_live_[A-Za-z0-9]{20,}"),
            new Token("npm token", List.of("npm_"), "(?<![A-Za-z0-9])npm_[A-Za-z0-9]{36}"),
            new Token("AI provider key", List.of("sk-ant-", "sk-proj-", "sk-svcacct-"),
                    "(?<![A-Za-z0-9])sk-(?:ant|proj|svcacct)-[A-Za-z0-9_-]{20,}"),
            new Token("Bearer token literal", List.of("Bearer", "bearer", "BEARER"),
                    "(?i)Bearer\\s+[a-zA-Z0-9\\-._~+/]{20,}")
    );

    private static final Pattern PEM_HEADER = Pattern.compile(
            "(?i)-----BEGIN (?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----");
    private static final Pattern PEM_BODY = Pattern.compile("[A-Za-z0-9+/=]{40,}");

    private static final String TOKEN_ASSIGNMENT = "token assignment";
    private static final Set<String> SQL_EXTENSIONS = Set.of(".sql");
    private static final Set<String> BATCH_EXTENSIONS = Set.of(".bat", ".cmd");
    // REM and :: start a comment in a batch file, @REM too
    private static final Pattern BATCH_COMMENT = Pattern.compile("(?i)(@?rem(\\s|$)|::)");
    private static final Set<String> MAKE_EXTENSIONS = Set.of(".mk");
    // set /p NAME=text asks for the value, the text is the question
    private static final Pattern BATCH_PROMPT = Pattern.compile("(?i)@?set\\s+/p\\s");
    // %NAME% and !NAME! read a variable in a batch file, %NAME:~0,8% a part of it
    private static final Pattern BATCH_REFERENCE = Pattern.compile("%[A-Za-z_][^%\\s]*%|![A-Za-z_]\\w*!");
    // reset-password: docker-compose-up is a target with what it needs, NAME := x is an assignment
    private static final Pattern MAKE_RULE = Pattern.compile("[^:=\\s#][^:=#]*:(?![:=])[^=#]*(#.*)?");
    // keys that hold a credential, and how long a value must be to count as one
    // only a password is looked for as the argument of a call, secret("name") is mostly a name.
    // a passphrase opens a key: passphrase: x, keyPassphrase = "x", setPassphrase("x")
    private static final String PASSWORD_KEYS = "password|passwd|pwd|passphrase";
    // pass alone often means "passed" (result.pass=passed), so it counts only after a word that names
    // what the password is for: db.pass, DB_PASS, dbPass, smtp-pass. bypass and pass-through stay quiet
    private static final String PREFIXED_PASS = "(?:db|database|datasource|jdbc|mysql|postgres|pg|mongo|redis"
            + "|rabbit|amqp|ldap|smtp|mail|ftp|sftp|ssh|user|admin|root|keystore|truststore)[._-]?pass(?![a-z-])";

    private static final List<Credential> CREDENTIALS = List.of(
            new Credential("password/passwd assignment", PASSWORD_KEYS + "|" + PREFIXED_PASS, 6),
            new Credential("api_key assignment", "api_key|apikey|api-key", 8),
            new Credential("secret/client_secret assignment", "secret_key|client_secret|secret", 8),
            // aws_secret_access_key in the credentials file and the environment, secretAccessKey in json and scripts,
            // aws-secret-access-key in github workflows
            new Credential("AWS secret access key assignment", "secret_access_key|secretaccesskey|secret-access-key", 16),
            new Credential(TOKEN_ASSIGNMENT, "token|auth_token|access_token", 8),
            new Credential("private_key assignment", "private_key|privatekey", 8)
    );

    private static final List<String> PLACEHOLDERS = List.of(
            "${", "#{", "$(", "<your", "your-", "your_",
            "example", "placeholder", "changeme", "change_me",
            "replace-me", "replace_me", "xxxxxxxx", "aaaaaaaa", "****", "password123"
    );

    // ant's replace task calls the text it searches for a token
    private static final Pattern ANT_REPLACE = Pattern.compile("<replace(filter)?\\s+token\\s*=");
    // the old form ENV NAME value in a dockerfile sets NAME, ENV A=1 B=2 is the new one
    private static final Pattern OLD_ENV = Pattern.compile("(?i)^(\\s*ENV\\s+[^\\s=]+)\\s+(?=\\S)");

    private static final Set<String> CODE_EXTENSIONS = Set.of(
            ".java", ".gradle", ".groovy", ".kt", ".kts", ".scala", ".py", ".js", ".ts", ".go",
            ".tsx", ".jsx", ".mjs", ".cjs", ".vue",
            // in sql a value is a string literal, u.password = l.password_hash compares two columns
            ".sql",
            // in powershell a word without quotes is a command, $p = Read-Host is not a password
            ".ps1",
            // not code, but a value without quotes is a reference there and not a secret
            ".tf", ".tfvars", ".toml"
    );

    private static final Pattern DOLLAR_REFERENCE = Pattern.compile("\\$[A-Za-z_{($]");
    // $CI_JOB_ID, a command can stand in any file: package.json, circleci, kubernetes
    private static final Pattern ENVIRONMENT_VARIABLE = Pattern.compile("\\$[A-Z][A-Z_]{2,}+(?![a-z])");
    private static final Set<String> DOLLAR_TEMPLATE_EXTENSIONS = Set.of(
            ".sh", ".bash", ".zsh", ".ps1", ".kt", ".kts", ".groovy", ".gradle");
    private static final Pattern COMPOSE_FILE = Pattern.compile("(docker-)?compose([.-][^/]*)?\\.ya?ml");

    private static final Pattern CONSTANT_NAME = Pattern.compile("[A-Z]+(_[A-Z]+)+");
    // "Password is required", or a text in a script that is not latin
    private static final Pattern PROSE = Pattern.compile("\\p{L}+[,.:;!?]?\\s.*|.*[\\p{L}&&[^\\x{0}-\\x{24F}]].*");
    // the label of an input field in any language: password: 'Repeat', "proxy-password": "Proxy-Passwort".
    // a random value has capitals inside its words too. possessive, a long value must not use up the stack
    private static final Pattern LABEL = Pattern.compile(
            "(?=.*\\p{Ll})\\p{Lu}+\\p{Ll}*([/-]\\p{Lu}*\\p{Ll}*)*+[.:!?]*");
    // the tokens of a parser have names such as "string.escape", one that gives access has digits
    private static final Pattern WORDS = Pattern.compile("[A-Za-z]+([._-][A-Za-z]+)*");
    // the key of a key and value pair is the name of a setting: password, db.password, client_secret
    private static final Pattern SETTING_KEY = Pattern.compile("[A-Za-z][\\w.-]*");
    private static final Pattern LETTERS_ONLY = Pattern.compile("[A-Za-z._-]+");
    // the calls that take exactly one key and one value, addEnv and withEnv too
    private static final Pattern PAIR_CALL = Pattern.compile(
            "\\b(?:put|putIfAbsent|setProperty|Map\\.entry|add|set|header|\\w*[eE]nv)\\s*\\($");
    // in Map.of the first, third, fifth argument is a key, so an even number of arguments comes before it
    private static final String ARGUMENT = "(?:\"(?:\\\\.|[^\"\\\\])*+\"|[^\"'(),]|\\([^\"'()]*+\\))++";
    private static final Pattern MAP_OF = Pattern.compile(
            "\\bMap\\.of\\s*\\((?:" + ARGUMENT + "," + ARGUMENT + ",)*+$");
    // a version in package.json or a lockfile: "parse-passwd": "^1.0.0"
    private static final Pattern VERSION = Pattern.compile("[\\^~<>=v]*\\d+(\\.[\\dx*]+)+([-+][\\w.]*)?");
    private static final Pattern EXPRESSION_TAIL = Pattern.compile("[^\\w.-].*$");
    private static final Pattern WORD_BOUNDARY = Pattern.compile("[._-]+|(?<=[a-z0-9])(?=[A-Z])");
    private static final Pattern WORD = Pattern.compile("[A-Za-z]+[0-9]?");
    private static final Set<String> CREDENTIAL_WORDS = Set.of(
            "password", "passwd", "pwd", "pass", "passphrase", "secret", "token", "key",
            "apikey", "secretkey", "privatekey", "accesstoken", "authtoken"
    );

    // how much of the code in front of a literal is looked at. bundled scripts have lines of 700,000 characters
    private static final int MAX_BEFORE = 100;

    // @Value("${db.password:x}"), the part after the colon is used when the setting is missing
    private static final Pattern SPRING_DEFAULT = Pattern.compile("\\$\\{([^}:]+):([^}]*)}");

    // scheme://user:password@host, the user can be empty: redis://:password@host. a / ends the host,
    // so http://localhost:8080/@scope/name has no password
    private static final Pattern URL_PASSWORD = Pattern.compile("://[^\\s/?#:@\"']*+:([^\\s/?#@\"']++)@(?!sha\\d+:)");

    // a password on the command line: mysql --password x. --password "$DB_PASSWORD", %DB_PASSWORD% in a
    // batch file and --password-stdin are fine
    private static final Pattern OPTION_PASSWORD = Pattern.compile(
            "(?i)(?:^|\\s)--?(?:password|passwd)\\s+(['\"]?)((?![-<`$%!])[^\\s'\"]{6,})\\1(?=\\s|$)");
    // curl -u user:x. only after curl, docker run -u app:group names a group
    private static final Pattern CURL_USER = Pattern.compile(
            "\\bcurl\\b.*?\\s(?:-u|--user)\\s+(['\"]?)[^\\s:'\"$%!]+:((?![<`$%!])[^\\s'\"]{6,})\\1(?=\\s|$)");
    private static final String COMMAND_LINE = "password on the command line";

    private record Token(String label, List<String> hints, Pattern pattern) {

        Token(String label, List<String> hints, String regex) {
            this(label, hints, Pattern.compile(regex));
        }
    }

    private record Credential(String label, Pattern assignment, Pattern quotedKey, Pattern quotedValue,
                              Pattern beforeLiteral, Pattern beforeArgument, Pattern value, Pattern insideLiteral) {

        Credential(String label, String keys, int minLength) {
            this(label,
                    // password=x, password: "x"
                    Pattern.compile("(?i)(" + keys + ")\\s*(?:[:?]=|[:=])\\s*['\"]?((?![<`$])[^\\s'\"{}]{" + minLength + ",})"),
                    // in json "password": "x", the whole value. only before a colon, [ "$TOKEN" = "x" ] is a comparison
                    Pattern.compile("(?i)(" + keys + ")['\"]\\s*:\\s*(['\"])([^'\"]*)\\2"),
                    Pattern.compile("(?![<`$])[^\\s'\"{}]{" + minLength + ",}"),
                    // the code in front of the literal in: String password = "x", or in go: password := "x"
                    Pattern.compile("(?i)(" + keys + ")\\s*(:=|[:=])$"),
                    // a call that takes a password as its argument: setPassword("x"), builder.password("x"),
                    // withPassword("x"), set_password("x") in python. not a constructor, new Password("x")
                    keys.startsWith(PASSWORD_KEYS)
                            ? Pattern.compile("(?i)(^|[.\\s])(?<!new\\s)((set|with)_?)?(" + PASSWORD_KEYS + ")\\s*\\($")
                            : null,
                    Pattern.compile("^(?!\\$)[^\\s'\"{}]{" + minLength + ",}"),
                    // "jdbc:h2:mem?user=sa&password=x"
                    Pattern.compile("(?i)(" + keys + ")=([a-z0-9][^\\s'\"${}&;]{" + (minLength - 1) + ",})"));
        }
    }

    // next is the first character after the literal that isn't a space, 0 at the end of the line
    private record Literal(String before, String content, char next) {}

    private SecretPatterns() {}

    static boolean isCode(String fileName) {
        return fileName.equals("Jenkinsfile") || ValidatorFileUtils.hasExtension(fileName, CODE_EXTENSIONS);
    }

    static boolean isMakefile(String fileName) {
        return fileName.equals("Makefile") || fileName.equals("makefile") || fileName.equals("GNUmakefile")
                || ValidatorFileUtils.hasExtension(fileName, MAKE_EXTENSIONS);
    }

    static boolean isComment(String fileName, String trimmed) {
        // //registry.npmjs.org/:_authToken=x is a setting
        if (trimmed.startsWith("//")) return !fileName.equals(".npmrc");
        if (trimmed.startsWith("--")) return ValidatorFileUtils.hasExtension(fileName, SQL_EXTENSIONS);
        if (ValidatorFileUtils.hasExtension(fileName, BATCH_EXTENSIONS) && BATCH_COMMENT.matcher(trimmed).lookingAt()) {
            return true;
        }
        return trimmed.startsWith("#") || trimmed.startsWith("*") || trimmed.startsWith("<!--");
    }

    // what kind of credential the line holds, null when there is none
    // path is relative to the project, with / between folders
    static String match(String path, String line, String nextLine, boolean inTextBlock) {
        String fileName = ValidatorFileUtils.fileName(path);
        if (isComment(fileName, line.trim()) || ANT_REPLACE.matcher(line).find()) return null;
        if (isMakefile(fileName) && MAKE_RULE.matcher(line).matches()) return null;
        boolean batch = ValidatorFileUtils.hasExtension(fileName, BATCH_EXTENSIONS);
        if (batch && BATCH_PROMPT.matcher(line.trim()).lookingAt()) return null;

        String match = matchToken(line);
        if (match != null || ValidatorFileUtils.isBundledScript(fileName, line)) return match;
        if (batch) line = BATCH_REFERENCE.matcher(line).replaceAll("\\${VARIABLE}");

        boolean code = isCode(fileName);
        // code that parses or writes keys mentions the header too, a real key has its body next to it
        if (PEM_HEADER.matcher(line).find()
                && (!code || PEM_BODY.matcher(line).find() || PEM_BODY.matcher(nextLine).find())) {
            return "private key block (PEM header)";
        }
        boolean templates = readsVariables(path, fileName);
        if (isDockerfile(fileName)) line = OLD_ENV.matcher(line).replaceFirst("$1=");
        return code ? matchCode(fileName, templates, line, inTextBlock) : matchAssignment(templates, line);
    }

    static String matchToken(String line) {
        for (Token token : TOKENS) {
            if (token.hints().stream().noneMatch(line::contains)) continue;
            Matcher matcher = token.pattern().matcher(line);
            while (matcher.find()) {
                if (!isPlaceholder(matcher.group())) return token.label();
            }
        }
        return null;
    }

    private static String matchAssignment(boolean templates, String line) {
        for (Credential c : CREDENTIALS) {
            Matcher matcher = c.assignment().matcher(line);
            while (matcher.find()) {
                // the action setup-java wants the name of a variable, gpg-passphrase: MAVEN_GPG_PASSPHRASE
                if (!isPlaceholder(matcher.group(2)) && !isContinued(line, matcher.end(2))
                        && !CONSTANT_NAME.matcher(matcher.group(2)).matches()
                        && !madeAtRunTime(templates, c, matcher.group(2))) return c.label();
            }
            Matcher quoted = c.quotedKey().matcher(line);
            while (quoted.find()) {
                if (isQuotedSecret(templates, c, quoted.group(3))) return c.label();
            }
        }
        String url = matchUrlPassword(templates, line);
        return url != null ? url : matchCommandLine(templates, line);
    }

    private static String matchCommandLine(boolean templates, String line) {
        Credential password = CREDENTIALS.get(0);
        for (Pattern option : List.of(OPTION_PASSWORD, CURL_USER)) {
            Matcher matcher = option.matcher(line);
            while (matcher.find()) {
                String value = matcher.group(2);
                // --password PASSWORD in a help text, curl -u user:password, docker run -u app:appgroup after curl
                if (!isPlaceholder(value) && !WORDS.matcher(value).matches()
                        && !madeAtRunTime(templates, password, value)) return COMMAND_LINE;
            }
        }
        return null;
    }

    private static String matchUrlPassword(boolean templates, String text) {
        Credential password = CREDENTIALS.get(0);
        Matcher matcher = URL_PASSWORD.matcher(text);
        while (matcher.find()) {
            String value = matcher.group(1);
            // %s and %(name)s are filled in later, "password" and "secret" stand for one
            if (password.quotedValue().matcher(value).matches()
                    && !value.startsWith("%s") && !value.startsWith("%(")
                    && !isPlaceholder(value)
                    && !looksLikeName(value)
                    && !madeAtRunTime(templates, password, value)) {
                return "password in a URL";
            }
        }
        return null;
    }

    // "password": "Password" and "changePassword": "Change Password" are labels, "^1.0.0" is a version
    private static boolean isQuotedSecret(boolean templates, Credential credential, String value) {
        return credential.quotedValue().matcher(value).matches()
                && !isPlaceholder(value)
                && !madeAtRunTime(templates, credential, value)
                && !looksLikeName(value)
                && !PROSE.matcher(value).matches()
                && !LABEL.matcher(value).matches()
                && !VERSION.matcher(value).matches();
    }

    // in code only a string literal can be a hardcoded secret, password = request.getParameter("x") is not one
    private static String matchCode(String fileName, boolean templates, String line, boolean inTextBlock) {
        if (inTextBlock) return matchInsideLiteral(templates, line);

        List<Literal> literals = literals(line);
        String pair = matchKeyAndValue(templates, literals);
        if (pair != null) return pair;
        for (Literal literal : literals) {
            boolean assigned = literal.before().endsWith("=") || literal.before().endsWith(":");
            // the only argument of the call, setPassword("x", y) or getProperty("password", "") is something else
            boolean argument = literal.before().endsWith("(") && literal.next() == ')';
            for (Credential c : CREDENTIALS) {
                boolean passedToCall = argument && c.beforeArgument() != null
                        && c.beforeArgument().matcher(literal.before()).find()
                        // the name of a field or a label: page.password("password-field"), setPassword("Kennwort")
                        && !WORDS.matcher(literal.content()).matches();
                boolean credentialBefore = (assigned && c.beforeLiteral().matcher(literal.before()).find()) || passedToCall;
                if (credentialBefore
                        && c.value().matcher(literal.content()).find()
                        && !isPlaceholder(literal.content())
                        && !madeAtRunTime(templates, c, literal.content())
                        && !looksLikeName(literal.content())
                        && !isText(fileName, c, literal.content())) {
                    return c.label();
                }
            }
            String match = matchSpringDefault(templates, literal.content());
            if (match == null) match = matchInsideLiteral(templates, literal.content());
            if (match != null) return match;
        }
        return null;
    }

    // a key and its value as two arguments: Map.of("password", "x"), props.put("password", "x").
    // in other calls the two only happen to be next to each other: getProperty("password", ""),
    // getSsl(null, "password", "classpath:test.jks") or Set.of("password", "token")
    private static String matchKeyAndValue(boolean templates, List<Literal> literals) {
        for (int i = 0; i + 1 < literals.size(); i++) {
            Literal key = literals.get(i);
            Literal value = literals.get(i + 1);
            boolean pairCall = value.next() == ')' && PAIR_CALL.matcher(key.before()).find();
            boolean mapOf = (value.next() == ')' || value.next() == ',') && MAP_OF.matcher(key.before()).find();
            if (!(pairCall || mapOf) || key.next() != ',' || !value.before().endsWith(",")
                    || !SETTING_KEY.matcher(key.content()).matches()) {
                continue;
            }
            String pair = "\"" + key.content() + "\": \"" + value.content() + "\"";
            for (Credential c : CREDENTIALS) {
                Matcher matcher = c.quotedKey().matcher(pair);
                if (matcher.find() && !LETTERS_ONLY.matcher(matcher.group(3)).matches()
                        && isQuotedSecret(templates, c, matcher.group(3))) {
                    return c.label();
                }
            }
        }
        return null;
    }

    private static String matchSpringDefault(boolean templates, String content) {
        Matcher matcher = SPRING_DEFAULT.matcher(content);
        while (matcher.find()) {
            String value = matcher.group(2);
            // in a shell command ${NAME:?text} and ${NAME:+x} have no default
            if (value.startsWith("?") || value.startsWith("+")
                    || looksLikeName(value) || PROSE.matcher(value).matches()) continue;
            String match = matchAssignment(templates, matcher.group(1) + "=" + value);
            // ${auth.token:Authorization} is the name of a header
            if (match != null && !(match.equals(TOKEN_ASSIGNMENT) && WORDS.matcher(value).matches())) return match;
        }
        return null;
    }

    private static String matchInsideLiteral(boolean templates, String content) {
        for (Credential c : CREDENTIALS) {
            Matcher matcher = c.insideLiteral().matcher(content);
            while (matcher.find()) {
                String value = matcher.group(2);
                // the first word is enough, sql has expressions such as lease_token=lease_token+1
                if (!isPlaceholder(value) && !looksLikeName(EXPRESSION_TAIL.matcher(value).replaceFirst(""))) {
                    return c.label();
                }
            }
        }
        return matchUrlPassword(templates, content);
    }

    private static boolean isText(String fileName, Credential credential, String value) {
        return PROSE.matcher(value).matches()
                || (credential.label().equals(TOKEN_ASSIGNMENT) && WORDS.matcher(value).matches())
                || (LABEL.matcher(value).matches() && ValidatorFileUtils.hasExtension(fileName, ValidatorFileUtils.SCRIPT_EXTENSIONS));
    }

    // a $ inside a value is part of it, Pa$$w0rd. in these files $name reads a variable, so the value is not
    // written down: scripts, dockerfiles, compose files, .env, ci pipelines and string templates
    private static boolean readsVariables(String path, String fileName) {
        return ValidatorFileUtils.hasExtension(fileName, DOLLAR_TEMPLATE_EXTENSIONS)
                || isDockerfile(fileName) || fileName.equals("Jenkinsfile") || COMPOSE_FILE.matcher(fileName).matches()
                || fileName.equals(".env") || fileName.startsWith(".env.") || fileName.equals(".gitlab-ci.yml")
                || ("/" + path).contains("/.github/workflows/");
    }

    static boolean isDockerfile(String fileName) {
        return fileName.equals("Dockerfile") || fileName.startsWith("Dockerfile.") || fileName.endsWith(".Dockerfile");
    }

    // ci$GITHUB_RUN_ID is made at run time. hunter2hunter2$X is not, the part before the $ is long enough on its own
    private static boolean madeAtRunTime(boolean templates, Credential credential, String value) {
        Matcher reference = (templates ? DOLLAR_REFERENCE : ENVIRONMENT_VARIABLE).matcher(value);
        return reference.find() && !credential.value().matcher(value.substring(0, reference.start())).find();
    }

    // PASSWORD="test-$(openssl rand -hex 16)" is made up at run time
    private static boolean isContinued(String line, int end) {
        // the value stops in front of { and (, so Test-${SUFFIX} ends with its $
        boolean afterDollar = end > 0 && line.charAt(end - 1) == '$';
        return line.startsWith("$(", end) || line.startsWith("${", end)
                || (afterDollar && (line.startsWith("{", end) || line.startsWith("(", end)));
    }

    // PASSWORD = "db.password" is the name of a setting, not its value
    static boolean looksLikeName(String value) {
        if (CONSTANT_NAME.matcher(value).matches()) return true;

        String last = "";
        for (String word : WORD_BOUNDARY.split(value)) {
            if (word.isEmpty()) continue;
            if (!WORD.matcher(word).matches()) return false;
            last = word;
        }
        return CREDENTIAL_WORDS.contains(last.toLowerCase(Locale.ROOT));
    }

    static boolean isPlaceholder(String value) {
        String lower = value.toLowerCase(Locale.ROOT);
        return PLACEHOLDERS.stream().anyMatch(lower::contains);
    }

    private static char nextNonSpace(String line, int from) {
        for (int i = from; i < line.length(); i++) {
            if (!Character.isWhitespace(line.charAt(i))) return line.charAt(i);
        }
        return 0;
    }

    // a literal without an end on this line is left out
    private static List<Literal> literals(String line) {
        List<Literal> result = new ArrayList<>();
        int start = -1;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (start >= 0 && c == '\\') {
                i++;
            } else if (start < 0 && (c == '"' || c == '\'')) {
                start = i;
            } else if (start >= 0 && c == line.charAt(start)) {
                result.add(new Literal(line.substring(Math.max(0, start - MAX_BEFORE), start).stripTrailing(),
                        line.substring(start + 1, i), nextNonSpace(line, i + 1)));
                start = -1;
            }
        }
        return result;
    }
}
