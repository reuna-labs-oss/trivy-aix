# AIX
Trivy supports the following scanners for OS packages.

|    Scanner    | Supported |
|:-------------:|:---------:|
|     SBOM      |     ✓     |
| Vulnerability |     -     |
|    License    |     -     |

Please see [here](index.md#supported-os) for supported versions.

!!! warning
    The vulnerability database has no advisories for AIX. Neither filesets nor RPM packages of the AIX Toolbox are checked for vulnerabilities.

    Trivy logs a warning whenever it scans an AIX system for vulnerabilities of OS packages.
    The JSON report has the field `Warnings` in the result for the OS packages, the summary table shows `-` (not scanned) and not `0`,
    and the detailed table shows the warning. Other formats have no place for it, so look at the log, and the exit code is not affected.
    Use FLRT/FLRTVC by IBM to check filesets.

[Language-specific packages](../language/index.md), such as Go binaries and JAR files, are scanned as on other systems,
including those that were installed by filesets or RPM packages.

## SBOM
Trivy reads files, and runs no commands, so this works for images and copies of root file systems as well.

- Installed filesets are read from the software vital product database (the files `product` in `/usr/lib/objrepos`, `/usr/share/lib/objrepos` and `/etc/objrepos`).
- RPM packages of the AIX Toolbox are read from `/opt/freeware/packages`.

The version of the OS is that of the fileset `bos.rte`. It doesn't include the service pack that `oslevel -s` shows.
An image has the filesets only if it contains at least one of these databases. Interim fixes (`emgr`) are not listed.

## Trivy on AIX
`hack/aix/build.sh` builds Trivy for AIX.

The unpacked vulnerability database has about 2 GB, but files can't be larger than 1 GB by default on AIX.
Raise the limit `fsize` of the user, e.g. with `chuser fsize=-1 <user>`, and log in again, before running Trivy.

SQLite databases, such as the Java DB, are locked with a file next to them (`trivy-java.db.lock`).
If the lock is held for more than a minute, the scan fails with the error `database is locked`.
A process that was killed can leave this file behind: remove it if no other Trivy is running.
