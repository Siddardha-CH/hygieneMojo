package io.github.hygienelabs.hygiene.model;

import org.apache.maven.model.Dependency;
import org.apache.maven.project.MavenProject;

import java.io.File;
import java.util.List;
import java.util.Objects;

public final class ValidationContext {
    private final MavenProject       project;
    private final int                maxFileSizeMb;
    private final HygieneConfiguration configuration;
    private final boolean executionRoot;
    private final File localRepositoryDir;
    private final List<MavenProject> reactorProjects;
    private final boolean offline;

    private ValidationContext(Builder builder) {
        this.project       = Objects.requireNonNull(builder.project,        "project must not be null");
        this.maxFileSizeMb = builder.maxFileSizeMb;
        this.configuration = Objects.requireNonNull(builder.configuration,  "configuration must not be null");
        this.executionRoot = builder.executionRoot;
        this.localRepositoryDir = builder.localRepositoryDir;
        this.reactorProjects = builder.reactorProjects;
        this.offline = builder.offline;
    }

    public MavenProject getProject() {
        return project;
    }

    public File getProjectRoot() {
        return project.getBasedir();
    }

    public int getMaxFileSizeMb() {
        return maxFileSizeMb;
    }

    public HygieneConfiguration getConfiguration() {
        return configuration;
    }

    public boolean isExecutionRoot() {
        return executionRoot;
    }

    // null when maven did not provide one
    public File getLocalRepositoryDir() {
        return localRepositoryDir;
    }

    public boolean isReactorModule(Dependency dep) {
        return isReactorModule(dep.getGroupId(), dep.getArtifactId(), dep.getVersion());
    }

    public boolean isReactorModule(String groupId, String artifactId, String version) {
        return reactorProjects.stream().anyMatch(p -> p.getGroupId().equals(groupId)
                && p.getArtifactId().equals(artifactId)
                && p.getVersion().equals(version));
    }

    // every project of the current build, empty outside a reactor
    public List<MavenProject> getReactorProjects() {
        return reactorProjects;
    }

    public boolean isOffline() {
        return offline;
    }

    // the project the build started in, where data for the whole build can be kept; this project outside a reactor
    public MavenProject getReactorRoot() {
        return reactorProjects.stream().filter(MavenProject::isExecutionRoot).findFirst().orElse(project);
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private MavenProject         project;
        private int                  maxFileSizeMb = 10;
        private HygieneConfiguration configuration = new HygieneConfiguration();
        private boolean              executionRoot = true;
        private File                 localRepositoryDir;
        private List<MavenProject>   reactorProjects = List.of();
        private boolean              offline;

        private Builder() {}

        public Builder project(MavenProject project) {
            this.project = project;
            return this;
        }

        public Builder maxFileSizeMb(int maxFileSizeMb) {
            if (maxFileSizeMb <= 0) {
                throw new IllegalArgumentException(
                        "maxFileSizeMb must be positive, got: " + maxFileSizeMb);
            }
            this.maxFileSizeMb = maxFileSizeMb;
            return this;
        }

        public Builder configuration(HygieneConfiguration configuration) {
            this.configuration = Objects.requireNonNull(configuration);
            return this;
        }

        public Builder executionRoot(boolean executionRoot) {
            this.executionRoot = executionRoot;
            return this;
        }

        public Builder localRepositoryDir(File localRepositoryDir) {
            this.localRepositoryDir = localRepositoryDir;
            return this;
        }

        public Builder reactorProjects(List<MavenProject> reactorProjects) {
            this.reactorProjects = reactorProjects != null ? List.copyOf(reactorProjects) : List.of();
            return this;
        }

        public Builder offline(boolean offline) {
            this.offline = offline;
            return this;
        }

        public ValidationContext build() {
            return new ValidationContext(this);
        }
    }
}
