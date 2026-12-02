# Security

reportlint reads markdown files and an optional config file. It does not open network connections, start other programs, or write anything except the output file you name and, with `--fix`, the report you ask it to fix.

## Reporting a vulnerability

Please report vulnerabilities privately. Use either:

- GitHub private vulnerability reporting on this repository (Security tab, "Report a vulnerability"), or
- email to info@uc.surf

Include the version, the command you ran, and a minimal input file. Do not open a public issue for an unfixed vulnerability.

Things that count: the program reading or writing a file it should not, running something it found in a report, being made to use the network, a regular expression or input that makes it hang or use unbounded memory, or printing a secret it should have redacted.

Things that do not count: a secret or path that the heuristics miss. The checks are heuristics and the README says so.
