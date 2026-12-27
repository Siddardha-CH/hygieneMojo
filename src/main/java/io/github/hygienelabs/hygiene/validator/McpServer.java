package io.github.hygienelabs.hygiene.validator;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

// works out what the command of an mcp server downloads when it starts
final class McpServer {

    private static final Pattern NPM_VERSION = Pattern.compile(".+@\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z.-]+)?(?:\\+[0-9A-Za-z.-]+)?");
    private static final Pattern PYTHON_VERSION = Pattern.compile(".+(?:==|@)\\d[^*,]*");
    private static final Pattern GIT_COMMIT = Pattern.compile(".*[#@][0-9a-f]{40}");
    private static final Pattern IMAGE_VERSION = Pattern.compile(".*(?:@sha256:[0-9a-f]{64}|:(?!latest)(?=[^:/]*\\d)[^:/]+)");

    // https:acme.com and https:/acme.com work in npm and uv as well
    private static final Pattern ADDRESS = Pattern.compile(
            "(.*?(?:://|\\bhttps?:[/\\\\]*))(?:[^/?#]*@)?([\\w.-]*).*", Pattern.DOTALL | Pattern.CASE_INSENSITIVE);
    // github:user:password@acme/mcp for example. an alias such as x@npm:y@latest is harmless
    private static final Pattern MAYBE_PASSWORD = Pattern.compile("(?<!npm):.*@", Pattern.DOTALL);

    private static final Set<String> NPM_OPTIONS = Set.of("-c", "--call", "--registry", "--cache", "-w", "--workspace");
    private static final Set<String> PYTHON_OPTIONS = Set.of(
            "-p", "--python", "--with", "--index-url", "-i", "--extra-index-url", "--index", "--default-index",
            "--refresh-package", "--pip-args", "--directory");
    private static final Set<String> CONTAINER_OPTIONS = Set.of(
            "-v", "--volume", "--mount", "-e", "--env", "--env-file", "-p", "--publish", "--name", "--network", "--net",
            "-w", "--workdir", "-u", "--user", "--entrypoint", "--platform", "-l", "--label", "--add-host", "-m",
            "--memory", "--cpus", "--gpus", "--pull", "-h", "--hostname", "--dns", "--tmpfs", "--cap-add", "--cap-drop",
            "--security-opt", "--restart", "--log-driver");

    private McpServer() {}

    // the package or image that has no fixed version, null when there is none
    static String unpinned(String command, List<String> args) {
        List<String> words = new ArrayList<>(List.of(command.strip().split("\\s+")));
        words.addAll(args);
        return unpinned(words);
    }

    private static String unpinned(List<String> given) {
        List<String> words = new ArrayList<>(given);
        while (!words.isEmpty()
                && (words.get(0).matches("[A-Za-z_][A-Za-z0-9_]*=.*")
                        || program(words.get(0)).equals("exec"))) {
            words.remove(0);
        }
        if (words.isEmpty()) {
            return null;
        }
        String first = program(words.get(0));
        words.set(0, first);
        // cmd /c npx on windows, and sh -c "npx ..." hide the real command
        if (first.equals("cmd") && words.size() > 2) {
            return unpinnedInScript(String.join(" ", words.subList(2, words.size())));
        }
        if (Set.of("sh", "bash", "zsh", "dash").contains(first)) {
            return unpinnedInShell(words);
        }
        String spec;
        Pattern pinned;
        if (starts(words, "npx") || starts(words, "bunx")) {
            spec = target(words, 1, NPM_OPTIONS, Set.of("-p", "--package"));
            pinned = NPM_VERSION;
        } else if (starts(words, "npm", "exec") || starts(words, "npm", "x") || starts(words, "pnpm", "dlx")
                || starts(words, "yarn", "dlx") || starts(words, "bun", "x")) {
            spec = target(words, 2, NPM_OPTIONS, Set.of("-p", "--package"));
            pinned = NPM_VERSION;
        } else if (starts(words, "uvx")) {
            spec = target(words, 1, PYTHON_OPTIONS, Set.of("--from"));
            pinned = PYTHON_VERSION;
        } else if (starts(words, "uv", "tool", "run")) {
            spec = target(words, 3, PYTHON_OPTIONS, Set.of("--from"));
            pinned = PYTHON_VERSION;
        } else if (starts(words, "pipx", "run")) {
            spec = target(words, 2, PYTHON_OPTIONS, Set.of("--spec"));
            pinned = PYTHON_VERSION;
        } else if (starts(words, "docker", "container", "run")
                || starts(words, "podman", "container", "run")) {
            spec = target(words, 3, CONTAINER_OPTIONS, Set.of());
            pinned = IMAGE_VERSION;
        } else if (starts(words, "docker", "run") || starts(words, "podman", "run")) {
            spec = target(words, 2, CONTAINER_OPTIONS, Set.of());
            pinned = IMAGE_VERSION;
        } else {
            return null;
        }
        if (spec == null || isLocal(spec) || spec.contains("${")) return null;
        return pinned.matcher(spec).matches() || GIT_COMMIT.matcher(spec).matches() ? null : spec;
    }

    // unwraps sh -c "..." and the like. every command in the script is checked,
    // not just the first, because a setup step such as cd, source or export
    // often comes before the server itself
    private static String unpinnedInShell(List<String> words) {
        int flag = -1;
        for (int i = 1; i < words.size(); i++) {
            if (words.get(i).matches("-[a-z]*c[a-z]*")) {
                flag = i;
                break;
            }
        }
        if (flag < 0 || flag + 1 >= words.size()) {
            return null;
        }
        // the script may arrive as one argument or spread over several
        return unpinnedInScript(String.join(" ", words.subList(flag + 1, words.size())));
    }

    // the first command in the script that has no fixed version, if any
    private static String unpinnedInScript(String script) {
        for (String segment : script.split("\\s*(?:&&|\\|\\||[;|\\n])\\s*")) {
            String found = unpinned(wordsOf(segment));
            if (found != null) {
                return found;
            }
        }
        return null;
    }

    private static List<String> wordsOf(String segment) {
        List<String> words = new ArrayList<>();
        for (String token : segment.split("\\s+")) {
            String word = token;
            while (!word.isEmpty() && (word.charAt(0) == '"' || word.charAt(0) == '\'')) {
                word = word.substring(1);
            }
            while (!word.isEmpty()
                    && (word.charAt(word.length() - 1) == '"'
                            || word.charAt(word.length() - 1) == '\'')) {
                word = word.substring(0, word.length() - 1);
            }
            if (!word.isEmpty()) {
                words.add(word);
            }
        }
        return words;
    }

    // an address can hold a password, in front of the host, in the path or in the query
    static String printable(String spec) {
        Matcher address = ADDRESS.matcher(spec);
        boolean found = address.matches();
        // a mistyped address can have the password in front of the https://
        if (MAYBE_PASSWORD.matcher(found ? address.group(1) : spec).find()) return "an address";
        return found ? address.group(1) + address.group(2) + "/..." : spec;
    }

    private static String program(String command) {
        String name = command.substring(Math.max(command.lastIndexOf('/'), command.lastIndexOf('\\')) + 1);
        return name.toLowerCase(Locale.ROOT).replaceFirst("\\.(cmd|exe|bat)$", "");
    }

    private static boolean starts(List<String> words, String... expected) {
        return words.size() > expected.length && words.subList(0, expected.length).equals(List.of(expected));
    }

    // the first word that is no option, unless an option names the package. withValue options take the next word
    private static String target(List<String> words, int from, Set<String> withValue, Set<String> naming) {
        for (int i = from; i < words.size(); i++) {
            String word = words.get(i);
            int equals = word.indexOf('=');
            if (naming.contains(word)) return i + 1 < words.size() ? words.get(i + 1) : null;
            if (equals > 0 && naming.contains(word.substring(0, equals))) return word.substring(equals + 1);
            if (withValue.contains(word)) {
                i++;
            } else if (!word.startsWith("-")) {
                return word;
            }
        }
        return null;
    }

    private static boolean isLocal(String spec) {
        return spec.startsWith(".") || spec.startsWith("/") || spec.startsWith("~") || spec.startsWith("file:");
    }
}
