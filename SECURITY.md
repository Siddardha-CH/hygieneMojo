# Security policy

## Supported versions

Only the [latest release](https://github.com/HygieneLabs/hygieneMojo/releases/latest) gets security fixes.

## Reporting a vulnerability

Please **do not open a public issue**. Report the problem through [GitHub's private vulnerability reporting](https://github.com/HygieneLabs/hygieneMojo/security/advisories/new) (**Security → Report a vulnerability**) and include:

- the plugin version;
- what an attacker could do;
- the steps or a small project that shows the problem.

## What counts

Examples of security problems in HygieneMojo:

- a secret value that ends up in the log or in a report;
- a scanned repository that makes the plugin run code or write outside `target/`.

A credential the plugin misses, or reports by mistake, is a normal bug. [Open an issue](https://github.com/HygieneLabs/hygieneMojo/issues/new/choose) for it, without the real credential.

## Verifying a release

Every release on Maven Central is signed with the GPG key in [publickey.asc](publickey.asc). Its fingerprint is `54540F3FD0094D1D06953BFAAFA76CB2B5659B6B`.

Download the `.jar` and its signature, the `.jar.asc` file, from the folder of the release on Maven Central, for example [version 0.8.0](https://repo1.maven.org/maven2/io/github/hygienelabs/hygiene-maven-plugin/0.8.0/). Versions before 0.8.0 are in [the folder of the old name](https://repo1.maven.org/maven2/io/github/abhinandanjoshii/hygiene-maven-plugin/) and have the same key. Then import the key and check the file:

```bash
gpg --import publickey.asc
gpg --verify hygiene-maven-plugin-0.8.0.jar.asc hygiene-maven-plugin-0.8.0.jar
```

The result is fine when `gpg` says `Good signature` and shows the fingerprint from above.

It also prints `WARNING: This key is not certified with a trusted signature!`, unless you have signed the key or marked it as trusted yourself. The warning is only about your own list of trusted keys and says nothing about the file. That's why it is important to compare the fingerprint.
