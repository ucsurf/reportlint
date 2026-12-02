# Path traversal in examplelib

## Summary

Confirmed exploitable: `examplelib.archive.extract()` writes files outside the target directory. All versions affected.

## Reproduction

I ran this in /home/alice/work/examplelib against 10.0.4.12:

```sh
python make_archive.py evil.tar
export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
python -c "import examplelib.archive as a; a.extract('evil.tar', '/tmp/out')"
```

The bug is here:
https://github.com/example-org/examplelib/blob/main/src/examplelib/archive.py#L42-L58

## Severity

CVSS 3.1: 9.8 Critical. `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N`

Thanks!
