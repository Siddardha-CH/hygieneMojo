package io.github.hygienelabs.hygiene.validator;

import io.github.hygienelabs.hygiene.TestGit;
import io.github.hygienelabs.hygiene.model.FindingLocation;
import io.github.hygienelabs.hygiene.model.HygieneConfiguration;
import io.github.hygienelabs.hygiene.model.Severity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

import static io.github.hygienelabs.hygiene.TestProjects.context;
import static io.github.hygienelabs.hygiene.TestProjects.write;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class HardcodedSecretValidatorTest {

    @TempDir
    Path root;

    private final HardcodedSecretValidator validator = new HardcodedSecretValidator();

    @Test
    void cleanFilePasses() throws Exception {
        write(root, "src/main/resources/application.properties", "server.port=8080\nspring.application.name=demo\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void passwordAssignmentIsError() throws Exception {
        write(root, "src/main/resources/application.properties", "server.port=8080\ndb.password=mysecret123\n");

        assertThat(validator.validate(context(root))).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.ERROR);
            assertThat(f.ruleId()).isEqualTo("HM-SEC-001");
            assertThat(f.message()).contains("password").doesNotContain("mysecret123");
            assertThat(f.location())
                    .isEqualTo(FindingLocation.at("src/main/resources/application.properties", 2));
        });
    }

    @Test
    void jsonPasswordIsError() throws Exception {
        write(root, "src/main/resources/config.json",
                "{\n  \"db\": {\n    \"user\": \"app\",\n    \"password\": \"hunter2hunter2\"\n  }\n}\n");

        assertThat(validator.validate(context(root))).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.ERROR);
            assertThat(f.ruleId()).isEqualTo("HM-SEC-001");
            assertThat(f.message()).contains("password").doesNotContain("hunter2hunter2");
            assertThat(f.location()).isEqualTo(FindingLocation.at("src/main/resources/config.json", 4));
        });
    }

    @Test
    void passOnItsOwnIsError() throws Exception {
        write(root, "src/main/resources/application.properties", "db.url=jdbc:postgresql://db/app\ndb.pass=hunter2hunter2\n");

        assertThat(validator.validate(context(root))).singleElement().satisfies(f -> {
            assertThat(f.ruleId()).isEqualTo("HM-SEC-001");
            assertThat(f.message()).contains("password").doesNotContain("hunter2hunter2");
            assertThat(f.location()).isEqualTo(FindingLocation.at("src/main/resources/application.properties", 2));
        });
    }

    @Test
    void passphraseIsErrorInEveryFormat() throws Exception {
        write(root, "src/main/resources/application.yml", "ssh:\n  passphrase: hunter2hunter2\n");
        write(root, "src/main/java/Keys.java", "class Keys {\n    String keyPassphrase = \"hunter2hunter2\";\n}\n");
        write(root, "src/main/java/Signer.java",
                "class Signer {\n    void sign(Gpg gpg) {\n        gpg.setPassphrase(\"hunter2hunter2\");\n    }\n}\n");

        assertThat(validator.validate(context(root))).hasSize(3).allSatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("HM-SEC-001");
            assertThat(f.message()).doesNotContain("hunter2hunter2");
        });
    }

    @Test
    void passphraseReferenceAndNameAreSkipped() throws Exception {
        write(root, "src/main/resources/application.yml", "ssh:\n  passphrase: ${SSH_PASSPHRASE}\n");
        write(root, "src/main/java/Keys.java",
                "class Keys {\n    static final String PASSPHRASE = \"ssh.passphrase\";\n}\n");
        write(root, ".github/workflows/release.yml",
                "with:\n  server-password: MAVEN_PASSWORD\n  gpg-passphrase: MAVEN_GPG_PASSPHRASE\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void wordsThatContainPassAreSkipped() throws Exception {
        write(root, "src/main/resources/application.properties",
                "proxy.bypass=internal-hosts-only\ncompass=north-north-east\npass-through=enabled-always\ntests.pass=true\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void passAfterWhatItIsForIsErrorInEveryFormat() throws Exception {
        write(root, "src/main/java/Db.java", "class Db {\n    String dbPass = \"hunter2hunter2\";\n}\n");
        write(root, "src/main/resources/application.yml", "dbPass: hunter2hunter2\n");
        write(root, "src/main/resources/mail.json", "{\"smtp_pass\": \"hunter2hunter2\"}\n");
        write(root, ".env", "MYSQL_PASS=hunter2hunter2\n");

        assertThat(validator.validate(context(root)))
                .extracting(f -> f.location().filePath())
                .containsExactlyInAnyOrder("src/main/java/Db.java", "src/main/resources/application.yml",
                        "src/main/resources/mail.json", ".env");
    }

    @Test
    void uppercaseExtensionIsScanned() throws Exception {
        write(root, "src/main/resources/App.YML", "db.password: mysecret123\n");

        assertThat(validator.validate(context(root))).singleElement().satisfies(f -> {
            assertThat(f.ruleId()).isEqualTo("HM-SEC-001");
            assertThat(f.location()).isEqualTo(FindingLocation.at("src/main/resources/App.YML", 1));
        });
    }

    @Test
    void nameOfAPassSettingIsSkipped() throws Exception {
        write(root, "src/main/java/Keys.java",
                "class Keys {\n    static final String DB_PASS = \"db.pass\";\n    String smtpPass = \"smtp-pass\";\n}\n");
        write(root, "src/main/resources/mapping.json", "{\"dbPass\": \"DB_PASS\"}\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void passMeaningPassedIsSkipped() throws Exception {
        write(root, "src/status.ts", "const COLORS = { pass: 'success', fail: 'danger' }\n");
        write(root, "src/main/resources/quality.json", "{\"pass\": \"success\", \"fail\": \"error\"}\n");
        write(root, "scripts/report.py", "first_pass = \"tokenize\"\n");
        write(root, "build.gradle", "def pass = \"PASSED\"\n");
        write(root, "src/main/resources/tests.properties", "result.pass=passed\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void jsonPlaceholderAndEmptyPasswordAreSkipped() throws Exception {
        write(root, "src/main/resources/config.json",
                "{\n  \"password\": \"${DB_PASS}\",\n  \"passwd\": \"\"\n}\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void jsonLabelsAreSkipped() throws Exception {
        write(root, "src/main/resources/i18n/en.json",
                "{\n  \"password\": \"Password\",\n  \"changePassword\": \"Change Password\",\n"
                        + "  \"secret\": \"Secret\"\n}\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void jsonVersionsAreSkipped() throws Exception {
        write(root, "package.json",
                "{\n  \"devDependencies\": {\n    \"parse-passwd\": \"^1.0.0\",\n"
                        + "    \"token-stream\": \"~2.1.0-beta.1\"\n  }\n}\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void shellComparisonIsSkipped() throws Exception {
        write(root, "scripts/release.sh", "if [ \"$TOKEN\" = \"undefined\" ]; then\n  exit 1\nfi\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void placeholderIsSkipped() throws Exception {
        write(root, "app.properties", "db.password=${DB_PASS}\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void commentIsSkipped() throws Exception {
        write(root, "app.properties", "# password=hunter2hunter2\n");
        write(root, "src/main/java/A.java", "// password = \"hunter2hunter2\";\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void awsAccessKeyIsError() throws Exception {
        write(root, "deploy.yml", "aws_key_id: AKIA" + "QWERTYUIOPASDFGH\n");

        assertThat(validator.validate(context(root))).singleElement()
                .satisfies(f -> assertThat(f.message()).contains("AWS access key"));
    }

    @Test
    void pemHeaderIsError() throws Exception {
        write(root, "keys.conf", "-----BEGIN RSA PRIVATE KEY-----\n");

        assertThat(validator.validate(context(root))).hasSize(1);
    }

    @Test
    void testSourcesAreSkipped() throws Exception {
        write(root, "src/test/resources/application.properties", "db.password=mysecret123\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void unscannedExtensionIsIgnoredUntilConfigured() throws Exception {
        write(root, "infra/main.hcl", "password = \"s3cr3tP4ss\"\n");
        assertThat(validator.validate(context(root))).isEmpty();

        HygieneConfiguration cfg = new HygieneConfiguration();
        cfg.setAdditionalScannedExtensions(List.of(".hcl"));
        assertThat(validator.validate(context(root, cfg))).hasSize(1);
    }

    @Test
    void highEntropyValueIsWarning() throws Exception {
        write(root, "app.properties", "client.credential = " + EntropyUtilsTest.RANDOM_40 + "\n");

        assertThat(validator.validate(context(root))).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.WARNING);
            assertThat(f.ruleId()).isEqualTo("HM-SEC-002");
            assertThat(f.message()).contains("bits/char").doesNotContain(EntropyUtilsTest.RANDOM_40);
            assertThat(f.location()).isEqualTo(FindingLocation.at("app.properties", 1));
        });
    }

    @Test
    void lowEntropyValueIsNotFlagged() throws Exception {
        write(root, "app.properties", "greeting = ThisIsJustAVeryLongCamelCaseIdentifierName\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void urlPathIsNotFlaggedByEntropy() throws Exception {
        write(root, "src/main/resources/application.properties",
                "docs.url=https://groups.google.com/g/google-web-toolkit-contributors/c/CqYH59Dt_rQ/m/uVGW1QdUsXUJ\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void tokenInUrlQueryIsStillFlagged() throws Exception {
        String url = "https://api.service.internal/?ref=" + EntropyUtilsTest.RANDOM_40;
        write(root, "src/main/resources/application.properties", "endpoint=" + url + "\n");

        assertThat(validator.validate(context(root))).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.WARNING);
            assertThat(f.ruleId()).isEqualTo("HM-SEC-002");
        });
    }

    @Test
    void classPathInJsonIsNotFlaggedByEntropy() throws Exception {
        write(root, "src/main/resources/resource-config.json",
                "{\n  \"pattern\": \"org/springframework/boot/task/SimpleAsyncTaskExecutorBuilder.class\"\n}\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void randomValueWithSlashIsStillFlagged() throws Exception {
        String secret = "Zt8q/Lm3+Vb7NcX2kR9sWd4Fh6Jp1Ty5Ug0Ae8Qo";
        write(root, "src/main/resources/application.properties", "client.credential=" + secret + "\n");

        assertThat(validator.validate(context(root))).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.WARNING);
            assertThat(f.ruleId()).isEqualTo("HM-SEC-002");
            assertThat(f.message()).doesNotContain(secret);
        });
    }

    @Test
    void trailingCommentBehindCodeIsNotFlaggedByEntropy() throws Exception {
        write(root, "src/main/java/Numbers.java",
                "class Numbers {\n    final byte maxChars = 22; // \"1.7976931348623157E308\"\n}\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void standaloneUrlInXmlIsNotFlaggedByEntropy() throws Exception {
        write(root, "pom.xml",
                "<project>\n  <url>\n    https://groups.google.com/g/google-web-toolkit-contributors/c/CqYH59Dt_rQ/m/uVGW1QdUsXUJ\n  </url>\n</project>\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "client.get(\"https://api.acme.io/?ref=%s\");",
            "connect(\"https://api.acme.io\", \"%s\");"
    })
    void secretsOnLinesWithUrlsInJavaAreStillFlagged(String template) throws Exception {
        String line = String.format(template, EntropyUtilsTest.RANDOM_40);
        write(root, "src/main/java/Client.java", "class Client {\n    void call() {\n        " + line + "\n    }\n}\n");

        assertThat(validator.validate(context(root))).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.WARNING);
            assertThat(f.ruleId()).isEqualTo("HM-SEC-002");
            assertThat(f.message()).doesNotContain(EntropyUtilsTest.RANDOM_40);
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "signalr=Endpoint=https://acme.service.signalr.net;AccessKey=%s"
    })
    void secretsInUrlUserInfoAndConnectionStringsAreStillFlagged(String template) throws Exception {
        String line = String.format(template, EntropyUtilsTest.RANDOM_40);
        write(root, "src/main/resources/application.properties", line + "\n");

        assertThat(validator.validate(context(root))).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.WARNING);
            assertThat(f.ruleId()).isEqualTo("HM-SEC-002");
            assertThat(f.message()).doesNotContain(EntropyUtilsTest.RANDOM_40);
        });
    }

    @Test
    void randomPasswordInUrlIsError() throws Exception {
        write(root, "src/main/resources/application.properties",
                "repo=https://deploy:" + EntropyUtilsTest.RANDOM_40 + "@git.acme.io/x.git\n");

        assertThat(validator.validate(context(root))).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.ERROR);
            assertThat(f.ruleId()).isEqualTo("HM-SEC-001");
            assertThat(f.message()).doesNotContain(EntropyUtilsTest.RANDOM_40);
        });
    }

    @Test
    void regexHitIsNotReportedTwice() throws Exception {
        write(root, "app.properties", "api_key=" + EntropyUtilsTest.RANDOM_40 + "\n");

        assertThat(validator.validate(context(root))).singleElement()
                .satisfies(f -> assertThat(f.severity()).isEqualTo(Severity.ERROR));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '~', value = {
            "aws.ini | aws_secret_access_key = Zt8q/Lm3+Vb7NcX2kR9sWd4Fh6Jp1Ty5Ug0Ae8Qo",
            "deploy.sh | export AWS_SECRET_ACCESS_KEY=Zt8q/Lm3+Vb7NcX2kR9sWd4Fh6Jp1Ty5Ug0Ae8Qo",
            "aws.json | \"secretAccessKey\": \"Zt8q/Lm3+Vb7NcX2kR9sWd4Fh6Jp1Ty5Ug0Ae8Qo\",",
            "client.js | const s3 = new S3({ secretAccessKey: 'Zt8q/Lm3+Vb7NcX2kR9sWd4Fh6Jp1Ty5Ug0Ae8Qo' })",
            ".github/workflows/deploy.yml | aws-secret-access-key: Zt8q/Lm3+Vb7NcX2kR9sWd4Fh6Jp1Ty5Ug0Ae8Qo"
    })
    void awsSecretAccessKeyIsOneError(String file, String line) throws Exception {
        write(root, file, line + "\n");

        assertThat(validator.validate(context(root))).singleElement().satisfies(f -> {
            assertThat(f.ruleId()).isEqualTo("HM-SEC-001");
            assertThat(f.severity()).isEqualTo(Severity.ERROR);
        });
    }

    @Test
    void awsSecretAccessKeyStaysFoundWithoutEntropyDetection() throws Exception {
        write(root, "deploy.sh", "export AWS_SECRET_ACCESS_KEY=Zt8q/Lm3+Vb7NcX2kR9sWd4Fh6Jp1Ty5Ug0Ae8Qo\n");
        HygieneConfiguration cfg = new HygieneConfiguration();
        cfg.setEntropyDetection(false);

        assertThat(validator.validate(context(root, cfg))).extracting(f -> f.ruleId()).containsExactly("HM-SEC-001");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "export AWS_SECRET_ACCESS_KEY=${AWS_SECRET_ACCESS_KEY}",
            "aws_secret_access_key =",
            "aws_secret_access_key = <your secret access key>"
    })
    void awsSecretAccessKeyReferencesPass(String line) throws Exception {
        write(root, "deploy.sh", line + "\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void awsSecretAccessKeyFromTheSecretsOfAWorkflowPasses() throws Exception {
        write(root, ".github/workflows/deploy.yml",
                "aws-secret-access-key: ${{ secrets.AWS_SECRET_ACCESS_KEY }}\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void entropyDetectionCanBeDisabled() throws Exception {
        write(root, "app.properties", "client.credential = " + EntropyUtilsTest.RANDOM_40 + "\n");
        HygieneConfiguration cfg = new HygieneConfiguration();
        cfg.setEntropyDetection(false);

        assertThat(validator.validate(context(root, cfg))).isEmpty();
    }

    @Test
    void thresholdIsConfigurable() throws Exception {
        write(root, "app.properties", "client.credential = " + EntropyUtilsTest.RANDOM_32 + "\n");
        HygieneConfiguration strict = new HygieneConfiguration();
        strict.setEntropyThreshold(5.5);

        assertThat(validator.validate(context(root))).hasSize(1);
        assertThat(validator.validate(context(root, strict))).isEmpty();
    }

    @Test
    void lineWithoutAssignmentIsIgnored() throws Exception {
        write(root, "notes.json", "[\"" + EntropyUtilsTest.RANDOM_40 + "\"]\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void lockfilesAreNotEntropyScanned() throws Exception {
        write(root, "package-lock.json", "\"integrity\": \"sha512-" + EntropyUtilsTest.RANDOM_40 + "\"\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void uuidValueIsNotFlagged() throws Exception {
        write(root, "app.yml", "instance-id: " + EntropyUtilsTest.UUID + "\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void hexDigestIsFlaggedAsPossibleSecret() throws Exception {
        write(root, "app.properties", "signing.digest=" + EntropyUtilsTest.HEX_40 + "\n");

        assertThat(validator.validate(context(root))).singleElement()
                .satisfies(f -> assertThat(f.ruleId()).isEqualTo("HM-SEC-002"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "String token = parseToken(pattern, indexRef);",
            "String password = request.getParameter(\"password\");",
            "this.clientSecret = clientSecret;",
            "TypeToken<?> typeToken = TypeToken.get(type);",
            "for (TypeToken<?> typeToken : allTokens) {",
            ".transform(TypeToken::getRawType)",
            "sb.append(\", password=\").append(password);",
            "String url = \"SELECT 1 WHERE password=:password\";",
            "String sql = \"UPDATE t SET lease_token=lease_token+1, lease_expire_at=?\";",
            "char quote = '\"'; String token = nextToken(quote);",
            "boolean pkcs1 = text.contains(\"-----BEGIN RSA PRIVATE KEY-----\");"
    })
    void codeThatHandlesCredentialsIsNotASecret(String line) throws Exception {
        write(root, "src/main/java/A.java", line + "\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "@Value(\"${db.password}\") String password;",
            "@Value(\"${db.password:}\") String password;",
            "@Value(\"${db.password:${DB_PASSWORD}}\") String password;",
            "@Value(\"${db.password:changeme}\") String password;",
            "@Value(\"${spring.datasource.password:db.password}\") String password;",
            "@Value(\"${app.token-header:X-Auth-Token}\") String header;",
            "@Value(\"${jwt.token-validity:86400000}\") long validity;",
            "@Value(\"${auth.token:Authorization}\") String header;",
            "@Value(\"${db.password:Change Me}\") String password;",
            "String command = \"run ${DB_PASSWORD:?missing-value}\";",
            "String command = \"run ${DB_PASSWORD:+--password}\";"
    })
    void springDefaultThatIsNotASecretIsSkipped(String line) throws Exception {
        write(root, "src/main/java/A.java", line + "\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "static final String PASSWORD = \"password\";",
            "static final String SOCKS_PASSWORD = \"java.net.socks.password\";",
            "static final String CLIENT_SECRET = \"client-secret\";",
            "static final String TLS_PWD = \".tls.certPrivateKeyPassword\";",
            "static final String ENV_API_KEY = \"OPENAI_API_KEY\";",
            "static final String AUTH_DISABLED_TOKEN = \"AUTH_DISABLED\";"
    })
    void namesOfSettingsAreNotSecrets(String line) throws Exception {
        write(root, "src/main/java/A.java", line + "\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "String password = \"hunter2hunter2\";",
            "private static final String DB_PASSWORD = \"Tr0ub4dor&3\";",
            "@Login(user = \"sa\", password = \"hunter2hunter2\")",
            "String url = \"jdbc:mysql://db/app?user=sa&password=hunter2hunter2\";",
            "char quote = '\"'; String token = \"s3cr3t-t0ken-value\";",
            "@Value(\"${db.password:hunter2hunter2}\") String password;",
            "@Value(\"${oauth.client.secret:hunter2hunter2}\") private String clientSecret;"
    })
    void literalCredentialInCodeIsError(String line) throws Exception {
        write(root, "src/main/java/A.java", line + "\n");

        assertThat(validator.validate(context(root))).singleElement()
                .satisfies(f -> assertThat(f.ruleId()).isEqualTo("HM-SEC-001"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "Map<String, String> props = Map.of(\"password\", \"hunter2hunter2\");",
            "Map.of(\"user\", \"sa\", \"db.password\", \"hunter2hunter2\")",
            "props.put(\"client_secret\", \"hunter2hunter2\");",
            "headers.add(\"token\", \"s3cr3t-t0ken-value\");",
            "Map.of(\"user\", user.name(), \"password\", \"hunter2hunter2\")",
            "Map.entry(\"password\", \"hunter2hunter2\")",
            "container.addEnv(\"OPENSEARCH_INITIAL_ADMIN_PASSWORD\", \"hunter2hunter2\");"
    })
    void credentialPassedAsKeyAndValueIsError(String line) throws Exception {
        write(root, "src/main/java/A.java", line + "\n");

        assertThat(validator.validate(context(root))).singleElement()
                .satisfies(f -> assertThat(f.ruleId()).isEqualTo("HM-SEC-001"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "String password = System.getProperty(\"password\", \"\");",
            "log.info(\"password\", \"is missing\");",
            "Map.of(\"password\", password)",
            "Map.of(\"password\", \"${DB_PASSWORD}\")",
            "Map.of(\"password\", \"changeme\")",
            "Map.of(\"password\", \"db.password\")",
            "Set<String> masked = Set.of(\"password\", \"token\", \"authorization\", \"credentials\");",
            "\".netrc\", \"_netrc\", \".pypirc\", \".git-credentials\", \".pgpass\", \".htpasswd\", \"kubeconfig\"",
            "Set.of(\"pgpass\", \"htpasswd\", \"auth-token\", \"refresh_token\")",
            "messages.put(\"password\", \"Passwort\");",
            "map.put(\"password\", \"hunter2hunter2\" + suffix);",
            "Ssl ssl = getSsl(null, \"password\", \"classpath:test.jks\");",
            "this(\"client-keystore.p12\", \"password\", \"client-truststore.p12\", \"password\");",
            "table.addColumn(\"password\", \"VARCHAR(255)\");",
            "List.of(\"username\", \"password\", \"oauth2\");",
            "Map.of(\"field\", \"password\", \"hunter2hunter2\", \"x\")"
    })
    void keyAndValueThatAreNotASecretAreSkipped(String line) throws Exception {
        write(root, "src/main/java/A.java", line + "\n");

        assertThat(validator.validate(context(root))).extracting(f -> f.ruleId()).doesNotContain("HM-SEC-001");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "dataSource.setPassword(\"hunter2hunter2\");",
            "Config config = Config.builder().password(\"hunter2hunter2\").build();",
            "postgres.withPassword(\"hunter2hunter2\");",
            "user.set_password('hunter2hunter2')"
    })
    void literalCredentialPassedToASetterOrBuilderIsError(String line) throws Exception {
        write(root, "src/main/java/A.java", line + "\n");

        assertThat(validator.validate(context(root))).singleElement().satisfies(f -> {
            assertThat(f.ruleId()).isEqualTo("HM-SEC-001");
            assertThat(f.message()).doesNotContain("hunter2hunter2");
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "String fallback = System.getProperty(\"password\", \"\");",
            "dataSource.setPassword(password);",
            "log.info(\"password\", \"is missing\");",
            "dataSource.setPassword(\"db.password\");",
            "String stored = vault.getPassword(\"hunter2hunter2\");",
            "Secret secret = new Secret(\"database-credentials\");",
            "volume.secret(\"database-credentials\");",
            "page.password(\"password-field\");",
            "labels.setPassword(\"Kennwort\");",
            "client.token(\"hunter2hunter2\");",
            "Password password = new Password(\"hunter2hunter2\");"
    })
    void callsThatOnlyMentionACredentialAreSkipped(String line) throws Exception {
        write(root, "src/main/java/A.java", line + "\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void literalCredentialInTextBlockIsError() throws Exception {
        write(root, "src/main/java/A.java",
                "String p = \"\"\"\n  user=sa\n  password=hunter2hunter2\n  \"\"\";\nString token = nextToken();\n");

        assertThat(validator.validate(context(root))).singleElement()
                .satisfies(f -> assertThat(f.location().startLine()).isEqualTo(3));
    }

    @Test
    void literalCredentialInScalaTextBlockIsError() throws Exception {
        HygieneConfiguration cfg = new HygieneConfiguration();
        cfg.setAdditionalScannedExtensions(List.of(".scala"));
        write(root, "src/main/A.scala",
                "val p = \"\"\"\n  user=sa\n  password=hunter2hunter2\n  \"\"\"\nval token = nextToken()\n");

        assertThat(validator.validate(context(root, cfg))).singleElement()
                .satisfies(f -> assertThat(f.location().startLine()).isEqualTo(3));
    }

    @Test
    void textBlockDelimiterInACommentOrStringDoesNotHideTheRestOfTheFile() throws Exception {
        write(root, "src/main/java/A.java",
                "// a text block starts with \"\"\"\nclass A {\n    String password = \"hunter2hunter2\";\n}\n");
        write(root, "src/main/java/B.java",
                "String quotes = \"\\\"\\\"\\\"\";\n/* \"\"\" */\nString password = \"hunter2hunter2\";\n");
        write(root, "src/main/java/C.java",
                "/**\n * use \"\"\" for a text block\n */\nString password = \"hunter2hunter2\";\n");

        assertThat(validator.validate(context(root)))
                .extracting(f -> f.location().filePath() + ":" + f.location().startLine())
                .containsExactlyInAnyOrder("src/main/java/A.java:3", "src/main/java/B.java:3",
                        "src/main/java/C.java:4");
    }

    @ParameterizedTest
    @ValueSource(strings = {"Jenkinsfile", "build.groovy", "build.gradle", "deploy.py"})
    void literalCredentialInASingleQuoteTextBlockIsError(String file) throws Exception {
        write(root, file, "sh '''\n  export PASSWORD=hunter2hunter2\n'''\n");

        assertThat(validator.validate(context(root))).singleElement()
                .satisfies(f -> assertThat(f.location().startLine()).isEqualTo(2));
    }

    @ParameterizedTest
    @ValueSource(strings = {"app.js", "main.go", "main.tf", "run.ps1", "config.yml"})
    void tripleQuoteInANonTextBlockLanguageDoesNotHideALaterSecret(String file) throws Exception {
        write(root, file, "doc = \"\"\"\npassword = \"hunter2hunter2\"\n");

        assertThat(validator.validate(context(root))).singleElement()
                .satisfies(f -> assertThat(f.location().startLine()).isEqualTo(2));
    }

    @Test
    void singleQuotesStartNoTextBlockInJava() throws Exception {
        write(root, "src/main/java/A.java", "char c = '\\'';\nString password = \"hunter2hunter2\";\n");
        write(root, "deploy.py", "# see '''\npassword = \"hunter2hunter2\"\n");

        assertThat(validator.validate(context(root))).hasSize(2);
    }

    @Test
    void privateKeyInCodeIsErrorWhenItHasABody() throws Exception {
        write(root, "src/main/java/A.java", "String key = \"-----BEGIN PRIVATE KEY-----\\n\"\n    + \""
                + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw" + "ggSjAgEAAoIBAQ" + "\";\n");

        assertThat(validator.validate(context(root)))
                .filteredOn(f -> f.ruleId().equals("HM-SEC-001")).singleElement()
                .satisfies(f -> assertThat(f.location().startLine()).isEqualTo(1));
    }

    @Test
    void settingNameIsStillAValueInConfigFiles() throws Exception {
        write(root, "application.yml", "jwt:\n  secret: mall-admin-secret\n");

        assertThat(validator.validate(context(root))).hasSize(1);
    }

    @ParameterizedTest
    @ValueSource(strings = {"Dockerfile", "Dockerfile.dev", "docker/api.Dockerfile", "deploy.sh", ".mvn/jvm.config",
            ".mvn/settings.xml"})
    void buildAndDeployFilesAreScanned(String path) throws Exception {
        write(root, path, "KEY=AKIA" + "QWERTYUIOPASDFGH\n");

        assertThat(validator.validate(context(root))).singleElement()
                .satisfies(f -> assertThat(f.location().filePath()).isEqualTo(path));
    }

    @Test
    void javaPackageNamedTargetIsScanned() throws Exception {
        write(root, "src/main/java/com/acme/target/Config.java",
                "class Config {\n    String password = \"hunter2hunter2\";\n}\n");
        write(root, "target/classes/app.properties", "password=hunter2hunter2\n");

        assertThat(validator.validate(context(root))).singleElement()
                .satisfies(f -> assertThat(f.location().filePath()).isEqualTo("src/main/java/com/acme/target/Config.java"));
    }

    @Test
    void mavenDirectoryCanBeSkipped() throws Exception {
        write(root, ".mvn/jvm.config", "-Dtoken=s3cr3t-t0ken-value\n");
        HygieneConfiguration cfg = new HygieneConfiguration();
        cfg.setAdditionalSkipDirectories(List.of(".mvn"));

        assertThat(validator.validate(context(root))).hasSize(1);
        assertThat(validator.validate(context(root, cfg))).isEmpty();
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '~', value = {
            "Dockerfile | ENV DB_PASSWORD hunter2hunter2",
            "Dockerfile.dev | env API_KEY \"hunter2hunter2\"",
            "docker/api.Dockerfile | ENV  SPRING_DATASOURCE_PASSWORD  hunter2hunter2"
    })
    void oldEnvFormInADockerfileIsFound(String file, String line) throws Exception {
        write(root, file, line + "\n");

        assertThat(validator.validate(context(root))).singleElement()
                .satisfies(f -> assertThat(f.ruleId()).isEqualTo("HM-SEC-001"));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '~', value = {
            "Dockerfile | ENV DB_PASSWORD $DB_PASSWORD",
            "Dockerfile | ENV DB_PASSWORD ${DB_PASSWORD}",
            "Dockerfile | ENV DB_PASSWORD_FILE /run/secrets/db_password",
            "Dockerfile | # ENV DB_PASSWORD hunter2hunter2",
            "Dockerfile | RUN echo password hunter2hunter2 > /dev/null",
            "deploy.sh | ENV DB_PASSWORD hunter2hunter2"
    })
    void oldEnvFormIsOnlyReadInDockerfiles(String file, String line) throws Exception {
        write(root, file, line + "\n");

        assertThat(validator.validate(context(root))).extracting(f -> f.ruleId()).doesNotContain("HM-SEC-001");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '~', value = {
            "application.properties | db.password=Pa$$w0rd123",
            "settings.json | {\"password\": \"S3$cretValue99\"}",
            "Db.java | String password = \"Pa$$w0rd123\";",
            "application.yml | password: Pa$$w0rd123",
            "settings.yml | password: Pa$W0RD123",
            "Dockerfile | ENV PASSWORD=hunter2hunter2$X",
            ".github/workflows/ci.yml | run: DB_PASSWORD=hunter2hunter2$GITHUB_RUN_ID ./mvnw verify"
    })
    void passwordWithADollarIsFound(String file, String line) throws Exception {
        write(root, file, line + "\n");

        assertThat(validator.validate(context(root))).singleElement()
                .satisfies(f -> assertThat(f.ruleId()).isEqualTo("HM-SEC-001"));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '~', value = {
            "deploy.sh | PASSWORD=pre$DB_PASSWORD",
            "docker-compose.yml | POSTGRES_PASSWORD: pg$POSTGRES_SUFFIX",
            "Dockerfile | ENV PASSWORD=pre$SUFFIX",
            "App.kt | val password = \"pre$suffix\"",
            "settings.json | {\"password\": \"$DB_PASSWORD\"}",
            "application.yml | password: $2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
            ".github/workflows/ci.yml | run: DB_PASSWORD=ci$GITHUB_RUN_ID ./mvnw verify",
            ".gitlab-ci.yml | DB_PASSWORD: ci$CI_JOB_ID",
            ".env | DB_PASSWORD=dev$SUFFIX",
            ".circleci/config.yml | command: DB_PASSWORD=ci$CIRCLE_SHA1 ./mvnw verify",
            ".github/actions/db/action.yml | run: DB_PASSWORD=ci$GITHUB_RUN_ID ./start.sh",
            "package.json | {\"scripts\": {\"db\": \"DB_PASSWORD=dev$USER node db.js\"}}"
    })
    void dollarThatReadsAVariableOrStartsAHashIsNotASecret(String file, String line) throws Exception {
        write(root, file, line + "\n");

        assertThat(validator.validate(context(root))).extracting(f -> f.ruleId()).doesNotContain("HM-SEC-001");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '~', value = {
            "backup.sh | mysql --user app --password hunter2hunter2",
            "deploy.sh | curl -u app:hunter2hunter2 https://example.org",
            "deploy.sh | curl -s --user 'app:hunter2hunter2' https://example.org",
            "login.sh | docker login --username app --password \"hunter2hunter2\" registry.example.org",
            ".github/workflows/ci.yml | run: mysql --password hunter2hunter2 -e 'select 1'"
    })
    void passwordOnTheCommandLineIsFound(String file, String line) throws Exception {
        write(root, file, line + "\n");

        assertThat(validator.validate(context(root))).singleElement().satisfies(f -> {
            assertThat(f.ruleId()).isEqualTo("HM-SEC-001");
            assertThat(f.message()).contains("command line").doesNotContain("hunter2hunter2");
        });
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '~', value = {
            "backup.sh | mysql --user app --password \"$DB_PASSWORD\"",
            "backup.sh | mysql --user app --password ${DB_PASSWORD}",
            "login.sh | docker login --username app --password-stdin < token.txt",
            "backup.sh | mysql --password --user app",
            "deploy.sh | curl -u \"$USER:$PASS\" https://example.org",
            "deploy.sh | curl -u app:$API_PASSWORD https://example.org",
            "deploy.sh | curl -u app: https://example.org",
            "run.sh | docker run -u app:appgroup image",
            "deploy.bat | mysql --user app --password %DB_PASSWORD%",
            "deploy.cmd | curl -u app:!API_PASSWORD! https://example.org",
            "deploy.cmd | curl -u %USER%:%PASS% https://example.org",
            "backup.sh | mysql --password changeme",
            "backup.sh | echo \"  --password PASSWORD  the password of the user\"",
            "deploy.sh | curl -u user:password https://example.org",
            "deploy.sh | curl -fsSO https://example.org/a.tar && docker run -u app:appgroup image"
    })
    void passwordReadFromSomewhereElseOnTheCommandLineIsSkipped(String file, String line) throws Exception {
        write(root, file, line + "\n");

        assertThat(validator.validate(context(root))).extracting(f -> f.ruleId()).doesNotContain("HM-SEC-001");
    }

    @Test
    void valuesProducedAtRunTimeAreNotSecrets() throws Exception {
        write(root, "deploy.sh", String.join("\n",
                "PASSWORD=\"it-$(openssl rand -hex 16)\"",
                "TOKEN=`cat /run/secrets/token`",
                "PASSWORD=$1",
                "echo \"usage: deploy --password=<password>\"") + "\n");
        write(root, "pom.xml", "<replace token=\"javax.servlet\" value=\"jakarta.servlet\">\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void pinsAndChecksumsAreNotHighEntropySecrets() throws Exception {
        String hex = EntropyUtilsTest.HEX_40;
        write(root, ".github/workflows/ci.yml", "      - uses: actions/checkout@" + hex + " # v6\n");
        write(root, "Dockerfile", "ARG BASE=eclipse-temurin@sha256:" + hex + hex.substring(0, 24) + "\n");
        write(root, ".mvn/wrapper/maven-wrapper.properties", "distributionSha256Sum=" + hex + "\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void assignedValueTakesTextAfterFirstSeparator() {
        assertThat(HardcodedSecretValidator.assignedValue("a.b = c:d")).isEqualTo(" c:d");
        assertThat(HardcodedSecretValidator.assignedValue("key: v=1")).isEqualTo(" v=1");
        assertThat(HardcodedSecretValidator.assignedValue("no separator")).isNull();
        assertThat(HardcodedSecretValidator.assignedValue("trailing=")).isNull();
    }

    @Test
    void moduleTestSourcesAreSkippedFromReactorRoot() throws Exception {
        write(root, "module-a/src/test/resources/application.properties", "db.password=mysecret123\n");
        write(root, "module-a/src/main/resources/application.properties", "db.password=mysecret123\n");

        assertThat(validator.validate(context(root))).singleElement()
                .satisfies(f -> assertThat(f.location().filePath()).startsWith("module-a/src/main"));
    }

    @Test
    void placeholderElsewhereOnTheLineDoesNotHideASecret() throws Exception {
        write(root, "app.properties", "db.password=hunter2hunter2 # replace this example\n"
                + "example.password=hunter2hunter2\ndb.password=example-password\n");
        write(root, "src/main/java/A.java",
                "String password = \"hunter2hunter2\"; // your-password\nString password = \"your-password-here\";\n");

        assertThat(validator.validate(context(root))).extracting(f -> f.location().filePath() + ":" + f.location().startLine())
                .containsExactly("app.properties:1", "app.properties:2", "src/main/java/A.java:1");
    }

    // split up, so that this file holds no string another scanner would report
    @ParameterizedTest
    @CsvSource({
            "ASIA, QWERTYUIOPASDFG7, AWS access key",
            "ghp, _0123456789abcdefghijABCDEFGHIJ012345, GitHub token",
            "github_pat, _11ABCDEFG0123456789ab_0123456789abcdefghijABCDEFGHIJ0123456789abcdefg, GitHub token",
            "glpat, -0123456789abcdefghij, GitLab token",
            "xoxb, -123456789012-abcdefGHIJ, Slack token",
            "sk_live, _0123456789abcdefghij, Stripe",
            "npm, _0123456789abcdefghijABCDEFGHIJ012345, npm token",
            "sk-ant, -api03-0123456789abcdefghij, AI provider key"
    })
    void providerTokensAreErrors(String prefix, String rest, String label) throws Exception {
        write(root, "deploy.yml", "value: " + prefix + rest + "\n");

        assertThat(validator.validate(context(root))).singleElement().satisfies(f -> {
            assertThat(f.ruleId()).isEqualTo("HM-SEC-001");
            assertThat(f.message()).contains(label).doesNotContain(rest);
        });
    }

    @Test
    void textThatOnlyLooksLikeATokenPasses() throws Exception {
        write(root, "docs.yml", "a: AKIAIOSFODNN7" + "EXAMPLE\nb: ASIAPACIFICSOUTHEAST\nc: xoxb-xxxxxxxxxxxxxxxxxxxxxxxx\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"DSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK"})
    void everyKindOfPrivateKeyIsError(String kind) throws Exception {
        write(root, "keys.conf", "-----BEGIN " + kind + "-----\n");

        assertThat(validator.validate(context(root))).hasSize(1);
    }

    @Test
    void publicKeyPasses() throws Exception {
        write(root, "keys.conf", "-----BEGIN PUBLIC KEY-----\n-----BEGIN PGP PUBLIC KEY BLOCK-----\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '~', value = {
            "main.tf | password = \"hunter2hunter2\"",
            "prod.tfvars | db_password = \"hunter2hunter2\"",
            "app.toml | token = 'hunter2hunter2'",
            "app.py | PASSWORD = 'hunter2hunter2'",
            "app.js | const cfg = { password: 'hunter2hunter2' }",
            "app.ts | const apiKey: string = 'x'; login({ token: \"hunter2hunter2\" })",
            "app.go | password := \"hunter2hunter2\"",
            "App.kt | val password = \"hunter2hunter2\"",
            ".env.qa | DB_PASSWORD=hunter2hunter2",
            "app.json | \"password\": \"letmeinplease\",",
            "app.json | \"password\": \"LETMEINPLEASE\",",
            "app.json | \"api_key\": \"QwErTyUiOp\",",
            ".npmrc | //registry.npmjs.org/:_authToken=hunter2hunter2",
            "App.tsx | const cfg = { password: 'hunter2hunter2' }",
            "App.jsx | login({ token: \"hunter2hunter2\" })",
            "app.mjs | export const apiKey = 'hunter2hunter2'",
            "App.vue | data() { return { password: 'hunter2hunter2' } }",
            "build.groovy | def password = 'hunter2hunter2'",
            "Jenkinsfile | def password = \"hunter2hunter2\"",
            "deploy.ps1 | $password = \"hunter2hunter2\"",
            "Db.scala | val password = \"hunter2hunter2\"",
            "application.properties | spring.data.mongodb.uri=mongodb://app:hunter2hunter2@db.internal/shop",
            "application.yml | url: amqp://app:hunter2hunter2@mq.internal",
            ".env | REDIS_URL=redis://:hunter2hunter2@cache.internal:6379",
            "App.java | String url = \"postgres://app:hunter2hunter2@db.internal/shop\";",
            "app.py | URL = 'https://app:hunter2hunter2@example.com/shop'",
            "seed.sql | UPDATE users SET password = 'hunter2hunter2' WHERE id = 1;",
            "deploy.bat | set DB_PASSWORD=hunter2hunter2",
            "deploy.cmd | set API_KEY=hunter2hunter2",
            "deploy.cmd | curl https://%REPO_USER%:hunter2hunter2@repo.internal",
            "Makefile | DB_PASSWORD := hunter2hunter2",
            "GNUmakefile | DB_PASSWORD ?= hunter2hunter2",
            "release.mk | API_KEY = hunter2hunter2"
    })
    void otherLanguagesAndSettingsAreScanned(String file, String line) throws Exception {
        write(root, file, line + "\n");

        assertThat(validator.validate(context(root))).singleElement()
                .satisfies(f -> assertThat(f.ruleId()).isEqualTo("HM-SEC-001"));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '~', value = {
            "main.tf | password = var.db_password",
            "main.tf | password = \"${var.db_password}\"",
            "app.toml | token.workspace = true",
            "app.py | password = os.environ[\"DB_PASSWORD\"]",
            "app.js | const labels = { password: 'Password is required', token: 'Token' }",
            "app.js | const password = document.getElementById('password').value",
            "app.go | password := os.Getenv(\"DB_PASSWORD\")",
            "vendor.min.js | a={password:'hunter2hunter2'}",
            "theme.js | { token: 'string.escape', foreground: 'ce9178' },",
            "theme.js | { token: 'stringLiteral' },",
            "en.js | repeatPassword: 'Repeat',",
            "zh.js | invalidPassword: '\u539f\u59cb\u5bc6\u7801\u9519\u8bef',",
            "es.js | password: 'Contrase\u00f1a',",
            "es.json | \"password\": \"Contrase\u00f1a\",",
            "de.json | \"api-key\": \"API-Schl\u00fcssel\",",
            "da.json | \"password\": \"MQTT-adgangskode\",",
            "en.json | \"password\": \"Password:\",",
            "ru.json | \"password\": \"\u041f\u0430\u0440\u043e\u043b\u044c\",",
            "zh.json | \"invalidPassword\": \"\u539f\u59cb\u5bc6\u7801\u9519\u8bef\",",
            "form.ts | apiKey: 'st******ey',",
            "form.test.ts | apiKey: 'hunter2hunter2',",
            "__tests__/form.js | apiKey: 'hunter2hunter2',",
            "form_test.go | password := \"hunter2hunter2\"",
            "test_form.py | password = \"hunter2hunter2\"",
            "ci.yml | PASSWORD=\"Test-$(openssl rand -hex 16)\"",
            "ci.sh | PASSWORD=Test-${SUFFIX}",
            ".env.example | DB_PASSWORD=hunter2hunter2",
            ".npmrc | //registry.npmjs.org/:_authToken=${NPM_TOKEN}",
            "deploy.ps1 | $password = Read-Host -AsSecureString",
            "deploy.ps1 | $password = $env:DB_PASSWORD",
            "Jenkinsfile | environment { PASSWORD = credentials('db-password') }",
            "App.vue | <input type=\"password\" v-model=\"password\">",
            "App.test.tsx | apiKey: 'hunter2hunter2',",
            "application.yml | url: amqp://app:${MQ_PASS}@mq.internal",
            "application.yml | url: https://app@example.com/shop",
            "application.yml | url: http://localhost:8080/@scope/name",
            "application.yml | contact: someone@example.com",
            "application.yml | url: mongodb://user:password@localhost",
            "app.py | URL = 'redis://app:%(password)s@cache.internal'",
            "ci.sh | URL=https://app:$TOKEN_VALUE@github.com/shop",
            "application.yml | url: https://<user>:<password>@git.internal",
            ".github/workflows/ci.yml | uses: docker://alpine:3.20.3@sha256:3f9a1c7e5b2d8046af13ce97b5d2086e4a1f3c9b3f9a1c7e5b2d8046af13ce97",
            "seed.sql | -- password = 'hunter2hunter2'",
            "deploy.bat | REM set DB_PASSWORD=hunter2hunter2",
            "deploy.bat | @rem set DB_PASSWORD=hunter2hunter2",
            "deploy.cmd | :: set DB_PASSWORD=hunter2hunter2",
            "deploy.bat | set DB_PASSWORD=%CI_DB_PASSWORD%",
            "deploy.bat | set \"DB_PASSWORD=%CI_DB_PASSWORD:~0,16%\"",
            "deploy.cmd | set DB_PASSWORD=!CI_DB_PASSWORD!",
            "deploy.cmd | mvn deploy -Drepo.password=%REPO_PASSWORD%",
            "Makefile | update-token: build-image ## needs TOKEN=x",
            "Makefile | # DB_PASSWORD := hunter2hunter2",
            "Makefile | DB_PASSWORD ?= $(DB_PASSWORD_FROM_ENV)",
            "Makefile | DB_PASSWORD := ${DB_PASSWORD}",
            "seed.sql | INSERT INTO users (id, hash) VALUES ('9f86d081884c7d659a2feaa0c55ad015', 'X7kq9ZpL2mVt8RwB4nYc6HdJ3sQe');"
    })
    void referencesAndMessagesInOtherLanguagesPass(String file, String line) throws Exception {
        write(root, file, line + "\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void tokensInJenkinsfilesAreFound() throws Exception {
        String token = "ghp_" + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6";
        write(root, "Jenkinsfile", "environment { TOKEN = '" + token + "' }\n");

        assertThat(validator.validate(context(root))).extracting(f -> f.ruleId()).containsExactly("HM-SEC-001");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "schema.sql | SELECT u.id FROM users u JOIN login l ON u.password = l.password_hash;",
            "Makefile | reset-password: docker-compose-up",
            "deploy.bat | set /p PASSWORD=Please enter the password:",
            "deploy.cmd | @SET /P DB_PASSWORD=Password for the database: ",
            "build.mk | change-password: check-password-policy"
    })
    void sqlComparisonsMakeTargetsAndBatchPromptsAreSkipped(String row) throws Exception {
        String[] parts = row.split(" \\| ", 2);
        write(root, parts[0], parts[1] + "\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void scriptsForTheBrowserAreNotSearchedForRandomStrings() throws Exception {
        write(root, "chunk.tsx", "const data = 'Zm9vYmFyYmF6cXV4cXV1eHh5enp6YWJjZGVmZ2hpams0NTY3ODk='\n");
        write(root, "Chart.vue", "const data = 'Zm9vYmFyYmF6cXV4cXV1eHh5enp6YWJjZGVmZ2hpams0NTY3ODk='\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void bundledScriptsAreSearchedForProviderTokensOnly() throws Exception {
        String padding = "f();".repeat(200);
        write(root, "bundle.js", padding + "a={password:'hunter2hunter2'}\n");
        assertThat(validator.validate(context(root))).isEmpty();

        String token = "ghp" + "_0123456789abcdefghijABCDEFGHIJ012345";
        write(root, "bundle.js", padding + "a={x:'" + token + "'}\n");
        write(root, "vendor.min.js", "a={x:'" + token + "'}\n");
        assertThat(validator.validate(context(root))).hasSize(2);
    }

    @Test
    void browserScriptsAreNotEntropyScanned() throws Exception {
        write(root, "app.js", "const icon = '" + EntropyUtilsTest.RANDOM_40 + "'\n");

        assertThat(validator.validate(context(root))).isEmpty();
    }

    @Test
    void ignoredFilesCanHoldSecrets() throws Exception {
        write(root, ".env", "DB_PASSWORD=hunter2hunter2\n");
        write(root, "local/app.properties", "db.password=hunter2hunter2\n");
        write(root, ".gitignore", ".env\nlocal/\n");
        assertThat(validator.validate(context(root))).as("without git").isEmpty();

        TestGit.init(root);
        assertThat(validator.validate(context(root))).as("with git").isEmpty();

        TestGit.git(root, "add", "-f", ".env");
        assertThat(validator.validate(context(root))).as("committed anyway").singleElement()
                .satisfies(f -> assertThat(f.location().filePath()).isEqualTo(".env"));
    }

    // bundled scripts and data files have lines like these
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "bundle.js | f(\"a\",'b');",
            "bundle.js | token",
            "app.kt    | x = \"password=\"; ",
            "data.yml  | password",
            "data.yml  | aB3dE5fG7h",
            "data.yml  | 0123456789abcdef",
            "data.yml  | 'secret: '",
            "data.json | \"k\": \"v\", "
    })
    void veryLongLinesAreScannedQuickly(String file, String part) throws Exception {
        write(root, file, "x: " + part.repeat(1_000_000 / part.length()) + "\nx: " + " ".repeat(1_000_000) + "\n");

        assertTimeoutPreemptively(Duration.ofSeconds(10), () -> new HardcodedSecretValidator().validate(context(root)));
    }
}
