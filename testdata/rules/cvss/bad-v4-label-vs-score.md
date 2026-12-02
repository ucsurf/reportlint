# Path traversal in examplelib archive extraction

## Summary

`examplelib.archive.extract()` writes files outside the target directory when an archive member name contains `../`.

## Affected version

examplelib 2.4.1, commit `0123456789abcdef0123456789abcdef01234567`.

## Details

The member name is joined to the output directory without a check
([archive.py#L42-L58](https://github.com/example-org/examplelib/blob/0123456789abcdef0123456789abcdef01234567/src/examplelib/archive.py#L42-L58)).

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

CVSS 4.0: 8.7 Medium `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`

— Ugur Celik (ucsurf) · https://uc.surf
We find and report security issues in open source before attackers do. If our work helped you, a small contribution keeps it going and makes the internet a little safer for everyone: https://buymeacoffee.com/ucsurf
