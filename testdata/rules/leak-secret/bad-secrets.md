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
export GH=ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8
aws configure set aws_access_key_id AKIAIOSFODNN7EXAMPLE
curl -H 'Authorization: Bearer k3Jd93mXq0LpZt5RvB2nW8yHc7' http://localhost:8000/
password = "k8Jd93mXq0LpZt5R"
blob Zk3Jq9XvP2mT7wRb4Yh8NcLs1DfG6aQe
```

```text
-----BEGIN RSA PRIVATE KEY-----
```

## Impact

A crafted archive can overwrite files the process may write to, for example a startup script in the user's profile.

## Severity

CVSS 3.1: 6.5 Medium. `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N`

— Ugur Celik (ucsurf) · https://uc.surf
We find and report security issues in open source before attackers do. If our work helped you, a small contribution keeps it going and makes the internet a little safer for everyone: https://buymeacoffee.com/ucsurf
