package io.github.hygienelabs.hygiene.validator;

import io.github.hygienelabs.hygiene.model.Finding;
import io.github.hygienelabs.hygiene.model.FindingLocation;
import io.github.hygienelabs.hygiene.model.Severity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Path;
import java.util.List;

import static io.github.hygienelabs.hygiene.TestProjects.context;
import static io.github.hygienelabs.hygiene.TestProjects.write;
import static org.assertj.core.api.Assertions.assertThat;

class AgentConfigValidatorTest {

    @TempDir
    Path root;

    private List<Finding> run() {
        return new AgentConfigValidator().validate(context(root));
    }

    @ParameterizedTest
    @CsvSource({".mcp.json, mcpServers", ".cursor/mcp.json, mcpServers", ".vscode/mcp.json, servers",
            ".gemini/settings.json, mcpServers"})
    void unpinnedServerIsWarning(String file, String key) throws Exception {
        write(root, file, """
                {
                  // comments and trailing commas are common in these files
                  "%s": {
                    "docs": {"command": "npx",
                      "args": ["-y", "@acme/mcp@latest"],
                    },
                    "pinned": {"command": "npx", "args": ["-y", "@acme/mcp@1.2.3"]},
                    "remote": {"type": "http", "url": "https://mcp.acme.com"},
                  }
                }
                """.formatted(key));

        assertThat(run()).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.WARNING);
            assertThat(f.ruleId()).isEqualTo("HM-AI-001");
            assertThat(f.message()).contains("'docs'", "@acme/mcp@latest");
            assertThat(f.location()).isEqualTo(FindingLocation.at(file, 5));
        });
    }

    @Test
    void credentialInTheAddressOfAnUnpinnedServerIsNotPrinted() throws Exception {
        write(root, ".mcp.json", """
                {"mcpServers": {"acme": {"command": "uvx",
                  "args": ["--from", "git+https://oauth2:hunter2hunter2@git.acme.com/mcp.git", "server"]}}}
                """);

        assertThat(run()).singleElement().satisfies(f -> {
            assertThat(f.ruleId()).isEqualTo("HM-AI-001");
            assertThat(f.message()).contains("'acme'", "git.acme.com").doesNotContain("hunter2");
            assertThat(f.location()).isEqualTo(FindingLocation.at(".mcp.json", 2));
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "\"env\": {\"ACME_ACCESS_KEY\": \"hunter2hunter2\"}",
            "\"headers\": {\"Authorization\": \"Bearer hunter2hunter2\"}",
            "\"headers\": {\"X-Access-Key\": \"hunter2hunter2\"}",
            "\"args\": [\"--port\", \"3000\", \"--api-key\", \"hunter2hunter2\"]"
    })
    void credentialIsErrorAndNotPrinted(String entry) throws Exception {
        write(root, ".mcp.json", "{\"mcpServers\": {\"acme\": {\"command\": \"acme-mcp\",\n" + entry + "}}}");

        assertThat(run()).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.ERROR);
            assertThat(f.ruleId()).isEqualTo("HM-AI-002");
            assertThat(f.message()).contains("'acme'").doesNotContain("hunter2");
            assertThat(f.location().startLine()).isEqualTo(2);
        });
    }

    @Test
    void shellWrappedAndContainerRunServersAreChecked() throws Exception {
        write(root, ".mcp.json", """
                {"mcpServers": {
                    "shell": {"command": "sh", "args": ["-c", "npx -y @acme/mcp"]},
                    "container": {"command": "docker", "args": ["container", "run", "acme/mcp"]},
                    "pinnedShell": {"command": "bash", "args": ["-lc", "npx -y @acme/mcp@1.2.3"]},
                    "pinnedContainer": {"command": "docker",
                        "args": ["container", "run", "acme/mcp:1.2.3"]}
                }}""");

        assertThat(run()).hasSize(2).allSatisfy(f -> {
            assertThat(f.severity()).isEqualTo(Severity.WARNING);
            assertThat(f.ruleId()).isEqualTo("HM-AI-001");
        }).extracting(Finding::message)
                .anySatisfy(m -> assertThat(m).contains("shell"))
                .anySatisfy(m -> assertThat(m).contains("container"));
    }

    // the secret scan also reads json, a credential it finds there is reported once, by HM-SEC-001
    @ParameterizedTest
    @ValueSource(strings = {
            "\"env\": {\"ACME_API_KEY\": \"hunter2hunter2\"}",
            "\"headers\": {\"X-Api-Key\": \"hunter2hunter2\"}"
    })
    void credentialFoundBySecretScanIsReportedOnce(String entry) throws Exception {
        write(root, ".mcp.json", "{\"mcpServers\": {\"acme\": {\"command\": \"acme-mcp\",\n" + entry + "}}}");

        assertThat(run()).isEmpty();
        assertThat(new HardcodedSecretValidator().validate(context(root))).singleElement().satisfies(f -> {
            assertThat(f.ruleId()).isEqualTo("HM-SEC-001");
            assertThat(f.message()).doesNotContain("hunter2");
            assertThat(f.location().startLine()).isEqualTo(2);
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "\"env\": {\"ACME_API_KEY\": \"${ACME_API_KEY}\", \"TOKEN\": \"${input:token}\"}",
            "\"headers\": {\"Authorization\": \"Bearer ${ACME_TOKEN}\"}",
            "\"env\": {\"ACME_TOKEN_FILE\": \"secrets-directory\", \"MAX_TOKENS\": \"100000000\"}",
            "\"env\": {\"API_KEY\": \"your-api-key-here\", \"SECRET\": \"<secret goes here>\"}",
            "\"env\": {\"API_TOKEN\": \"/run/secrets/token\", \"LOG_LEVEL\": \"hunter2hunter2\"}",
            "\"env\": {\"API_TOKEN\": 12345678, \"PASSWORD\": \"\"}"
    })
    void referencesAndPlaceholdersPass(String entry) throws Exception {
        write(root, ".mcp.json", "{\"mcpServers\": {\"acme\": {\"command\": \"acme-mcp\",\n" + entry + "}}}");

        assertThat(run()).isEmpty();
    }

    @Test
    void tokenThatTheSecretScanFindsIsReportedOnce() throws Exception {
        write(root, ".mcp.json", "{\"mcpServers\": {\"gh\": {\"command\": \"gh-mcp\",\n\"env\": {\"TOKEN\": \"ghp"
                + "_0123456789abcdefghijABCDEFGHIJ012345\"}}}}");

        assertThat(run()).isEmpty();
        assertThat(new HardcodedSecretValidator().validate(context(root))).hasSize(1);
    }

    @Test
    void agentThatMayRunEverythingIsWarning() throws Exception {
        write(root, ".claude/settings.json", """
                {"permissions": {
                  "allow": ["Bash(mvn test)", "Read(**)",
                    "Bash(*)"],
                  "deny": ["Bash"]
                }}
                """);

        assertThat(run()).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.WARNING);
            assertThat(f.ruleId()).isEqualTo("HM-AI-003");
            assertThat(f.location()).isEqualTo(FindingLocation.at(".claude/settings.json", 3));
        });
    }

    @Test
    void enablingAllProjectMcpServersIsWarning() throws Exception {
        write(root, ".claude/settings.json", """
                {
                  "enableAllProjectMcpServers": true
                }
                """);

        assertThat(run()).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.WARNING);
            assertThat(f.ruleId()).isEqualTo("HM-AI-003");
            assertThat(f.location()).isEqualTo(FindingLocation.at(".claude/settings.json", 2));
        });
    }

    @Test
    void enablingAllProjectMcpServersFalseIsClean() throws Exception {
        write(root, ".claude/settings.json", "{\"enableAllProjectMcpServers\": false}\n");

        assertThat(run()).isEmpty();
    }

    @Test
    void homeDirectoryIsInfo() throws Exception {
        write(root, "AGENTS.md", "Run the tests.\nThe schema is in /Users/jsmith/work/schema.sql\nLogs: /home/user/logs\n");
        write(root, "docs/setup.md", "/Users/jsmith/work\n");

        assertThat(run()).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.INFO);
            assertThat(f.ruleId()).isEqualTo("HM-AI-004");
            assertThat(f.message()).doesNotContain("jsmith");
            assertThat(f.location()).isEqualTo(FindingLocation.at("AGENTS.md", 2));
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "not json", "[]", "{\"mcpServers\": []}", "{\"mcpServers\": {\"a\": 1}}", "{\"a\": \"\\\\\" /*"})
    void unreadableFilesAreNotOurProblem(String content) throws Exception {
        write(root, ".mcp.json", content);
        write(root, ".claude/settings.json", content);

        assertThat(run()).isEmpty();
    }

    @Test
    void commentsAreRemovedOnlyOutsideOfStrings() {
        assertThat(JsonComments.remove("{\"a\": \"// \\\" /* x */,]\", /* b */ \"c\": [1, 2, ], // d\n}"))
                .isEqualTo("{\"a\": \"// \\\" /* x */,]\",  \"c\": [1, 2]}");
    }
}
