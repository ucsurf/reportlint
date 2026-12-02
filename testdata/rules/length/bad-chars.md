# Path traversal in examplelib archive extraction

## Summary

`examplelib.archive.extract()` writes files outside the target directory when an archive member name contains `../`.

## Affected version

examplelib 2.4.1, commit `0123456789abcdef0123456789abcdef01234567`.

## Details

A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. A long sentence about the parser. 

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
