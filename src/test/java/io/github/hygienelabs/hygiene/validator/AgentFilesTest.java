package io.github.hygienelabs.hygiene.validator;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

class AgentFilesTest {

    @ParameterizedTest
    @ValueSource(strings = {
            "AGENTS.md",
            "CLAUDE.md",
            "GEMINI.md",
            "SKILL.md",
            "copilot-instructions.md",
            ".cursorrules",
            ".windsurfrules",
            ".clinerules"
    })
    void recognizesRootInstructionFiles(String path) {
        assertThat(AgentFiles.isInstruction(path)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "docs/AGENTS.md",
            "src/CLAUDE.md",
            "config/GEMINI.md",
            "agents/SKILL.md",
            "github/copilot-instructions.md",
            "ide/.cursorrules",
            "rules/.windsurfrules",
            "settings/.clinerules"
    })
    void acceptsInstructionFilesInProjectFolders(String path) {
        assertThat(AgentFiles.isInstruction(path)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            ".cursor/rules/java.mdc",
            ".cursor/rules/general.md",
            ".cursor/rules/java/spring.mdc",
            ".windsurf/rules/style.md",
            ".claude/commands/review.mdc",
            ".clinerules/01-coding.md",
            ".github/instructions/backend.instructions.md",
            ".github/instructions/deep/nested/rule.md",
            ".github/prompts/refactor.prompt.md",
            "packages/core/.cursor/rules/style.mdc",
            "packages/core/.github/prompts/test.md"
    })
    void recognizesInstructionPathsMatchingPattern(String path) {
        assertThat(AgentFiles.isInstruction(path)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "README.md",
            "docs/guide.md",
            "AGENTS.txt",
            "agents.md",
            ".github/workflows/ci.yml",
            ".github/ISSUE_TEMPLATE/bug.md",
            ".github/instructions/readme.txt",
            ".github/instructions/rule.mdc",
            ".github/prompts/prompt.mdc",
            "fake.cursor/rules/test.md",
            ".cursor/mcp.json",
            ".claude/settings.json",
            "cursorrules"
    })
    void rejectsNonInstructionFiles(String path) {
        assertThat(AgentFiles.isInstruction(path)).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            ".mcp.json",
            "mcp.json",
            "extensao/.mcp.json",
            "extensao/mcp.json",
            "navegacao/.cursor/mcp.json",
            "Code/.vscode/mcp.json",
            "terreno/package/server/.mcp.json",
            "google/.gemini/settings.json",
            "src/sub/.gemini/settings.json"
    })
    void acceptsMcpConfigFilesInProjectFolders(String path) {
        assertThat(AgentFiles.isMcpConfig(path)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "package.json",
            "settings.json",
            ".claude/settings.json",
            ".vscode/settings.json",
            ".gemini/other.json",
            ".gemini/sub/settings.json",
            "fake.gemini/settings.json",
            "not.mcp.json",
            "my-mcp.json"
    })
    void rejectsNonMcpConfigFiles(String path) {
        assertThat(AgentFiles.isMcpConfig(path)).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            ".claude/settings.json",
            ".claude/settings.local.json",
            "ia/.claude/settings.json",
            "ia/.claude/settings.local.json"
    })
    void acceptsClaudeSettingsFiles(String path) {
        assertThat(AgentFiles.isClaudeSettings(path)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "settings.json",
            "settings.local.json",
            ".gemini/settings.json",
            ".claude/mcp.json",
            ".claude/commands/review.md",
            ".claude/settings.dev.json",
            ".claude/sub/settings.json",
            ".claude/settings.json.bak",
            "fake.claude/settings.json",
            "fake.claude/settings.local.json"
    })
    void rejectsNonClaudeSettingsFiles(String path) {
        assertThat(AgentFiles.isClaudeSettings(path)).isFalse();
    }
}
