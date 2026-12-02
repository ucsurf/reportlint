# Path traversal in examplelib archive extraction

## Summary

`examplelib.archive.extract()` writes files outside the target directory when an archive member name contains `../`.

## Affected version

examplelib 2.4.1, commit `0123456789abcdef0123456789abcdef01234567`.

## Details

Step 0 of the walkthrough.
Step 1 of the walkthrough.
Step 2 of the walkthrough.
Step 3 of the walkthrough.
Step 4 of the walkthrough.
Step 5 of the walkthrough.
Step 6 of the walkthrough.
Step 7 of the walkthrough.
Step 8 of the walkthrough.
Step 9 of the walkthrough.
Step 10 of the walkthrough.
Step 11 of the walkthrough.
Step 12 of the walkthrough.
Step 13 of the walkthrough.
Step 14 of the walkthrough.
Step 15 of the walkthrough.
Step 16 of the walkthrough.
Step 17 of the walkthrough.
Step 18 of the walkthrough.
Step 19 of the walkthrough.

## Reproduction

```sh
python make_archive.py evil.tar
python -c "import examplelib.archive as a; a.extract('evil.tar', 'out')"
ls ..
```

Output:

```text
pwned.txt
```

## Impact

A crafted archive can overwrite files the process may write to, for example a startup script in the user's profile.

## Severity

CVSS 3.1: 6.5 Medium. `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N`

— Ugur Celik (ucsurf) · https://uc.surf
We find and report security issues in open source before attackers do. If our work helped you, a small contribution keeps it going and makes the internet a little safer for everyone: https://buymeacoffee.com/ucsurf
