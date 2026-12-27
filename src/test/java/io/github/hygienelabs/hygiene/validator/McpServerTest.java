package io.github.hygienelabs.hygiene.validator;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class McpServerTest {

    private static String unpinned(String line) {
        List<String> words = Arrays.asList(line.split(" "));
        String result = McpServer.unpinned(words.get(0), words.subList(1, words.size()));
        // some clients take the whole line as the command
        assertThat(McpServer.unpinned(line, List.of())).isEqualTo(result);
        return result;
    }

    @ParameterizedTest
    @CsvSource({
            "npx -y @acme/mcp, @acme/mcp",
            "npx -y @acme/mcp@latest --port 3000, @acme/mcp@latest",
            "npx mcp-remote@^1.2.3 https://x, mcp-remote@^1.2.3",
            "npx --package=@acme/mcp server, @acme/mcp",
            "npx -p @acme/mcp@1.0.0 -p other server, ''",
            "C:\\nodejs\\npx.cmd -y acme-mcp, acme-mcp",
            "cmd /c npx -y acme-mcp, acme-mcp",
            "pnpm dlx acme-mcp, acme-mcp",
            "npm exec -- acme-mcp, acme-mcp",
            "npm x -- acme-mcp, acme-mcp",
            "yarn dlx acme-mcp, acme-mcp",
            "bunx acme-mcp, acme-mcp",
            "bun x acme-mcp, acme-mcp",
            "sh -c \"cd /srv && npx -y @acme/mcp\", @acme/mcp",
            "bash -lc \"source ~/.nvm/nvm.sh && npx -y @acme/mcp\", @acme/mcp",
            "bash -c \"export A=1; npx -y @acme/mcp\", @acme/mcp",
            "uvx acme-mcp, acme-mcp",
            "uvx --python 3.12 --from git+https://github.com/acme/mcp server, git+https://github.com/acme/mcp",
            "uv tool run acme-mcp, acme-mcp",
            "pipx run acme-mcp, acme-mcp",
            "docker run -i --rm -e TOKEN -v /a:/b ghcr.io/acme/mcp, ghcr.io/acme/mcp",
            "docker run --rm localhost:5000/acme/mcp:latest, localhost:5000/acme/mcp:latest",
            "podman run --network=host acme/mcp, acme/mcp",
            "docker run -i acme/mcp:main, acme/mcp:main",
            "docker run -i acme/mcp:stable, acme/mcp:stable",
            "uvx acme-mcp==1.*, acme-mcp==1.*",
            "uvx acme-mcp==1.2.*, acme-mcp==1.2.*",
            "npx acme-mcp@1.2.3.*, acme-mcp@1.2.3.*"
    })
    void findsWhatIsNotPinned(String line, String expected) {
        assertThat(unpinned(line)).isEqualTo(expected.isEmpty() ? null : expected);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "npx -y @acme/mcp@1.2.3",
            "npx acme-mcp@1.2.3-beta.1",
            "npx -y ./tools/mcp",
            "npx -y /opt/tools/mcp",
            "npx -y ~/tools/mcp",
            "npx -y file:../mcp",
            "npx -y @acme/mcp@${MCP_VERSION}",
            "npx",
            "uvx acme-mcp==1.2.3",
            "uvx acme-mcp==1.2.3-rc1",
            "uvx acme-mcp@1.2",
            "uvx --from git+https://github.com/acme/mcp@0123456789abcdef0123456789abcdef01234567 server",
            "docker run -i acme/mcp:1.4",
            "docker run -i acme/mcp:1",
            "docker run -i acme/mcp:2025-01-15",
            "docker run -i acme/mcp:v1.4.2-alpine",
            "uvx acme-mcp==1.2.3rc1",
            "npx acme-mcp@1.2.3+build.5",
            "docker run -i acme/mcp@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "docker compose up",
            "node tools/server.js",
            "java -jar tools/mcp.jar",
            "cmd /c"
    })
    void acceptsPinnedAndLocalServers(String line) {
        assertThat(unpinned(line)).isNull();
    }

    @ParameterizedTest
    @CsvSource({
            "@acme/mcp@latest, @acme/mcp@latest",
            "localhost:5000/acme/mcp:latest, localhost:5000/acme/mcp:latest",
            "git+https://github.com/acme/mcp@main, git+https://github.com/...",
            "git+https://oauth2:hunter2@git.acme.com/mcp.git, git+https://git.acme.com/...",
            "git+https://hunter2@git.acme.com:8443/mcp.git, git+https://git.acme.com/...",
            "https://me:hunter2@x@acme.com/mcp.tgz, https://acme.com/...",
            "https://me:hun/ter2@acme.com/mcp.tgz, https://me/...",
            "https://acme.com/hunter2/mcp.tgz, https://acme.com/...",
            "https://acme.com?token=hunter2, https://acme.com/...",
            "mcp @ git+https://me:hunter2@acme.com/mcp, mcp @ git+https://acme.com/...",
            "https:me:hunter2@acme.com/mcp.tgz, https:acme.com/...",
            "HTTPS:/me:hunter2@acme.com/mcp.tgz, HTTPS:/acme.com/...",
            "https:\\\\me:hunter2@acme.com/mcp.tgz, https:\\\\acme.com/...",
            "https:acme.com/mcp.tgz?token=hunter2, https:acme.com/...",
            "mcp@https:me:hunter2@acme.com/mcp.tgz, mcp@https:acme.com/...",
            "github:me:hunter2@acme/mcp, an address",
            "github:hunter2@acme/mcp, an address",
            "mcp@gitlab:me:hunter2@acme/mcp, an address",
            "git:hunter2@github.com:acme/mcp.git, an address",
            "me:hunter2@acme.com/mcp.tgz, an address",
            "github:acme/mcp, github:acme/mcp",
            "git@github.com:acme/mcp.git, git@github.com:acme/mcp.git",
            "mcp@npm:@acme/mcp@latest, mcp@npm:@acme/mcp@latest",
            "npm:acme-mcp@next, npm:acme-mcp@next",
            "user:hunter2hunter2@https://acme.com/mcp.tgz, an address",
            "tool@npm:mcp@https://acme.com/mcp.tgz, tool@npm:mcp@https://acme.com/..."
    })
    void printsNoMoreOfAnAddressThanTheHost(String spec, String expected) {
        assertThat(McpServer.printable(spec)).isEqualTo(expected);
    }
}
