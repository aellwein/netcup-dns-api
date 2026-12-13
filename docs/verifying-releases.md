# Verifying releases

Every release from v1.0.7 onwards has a detached GPG signature for its source archive. Releases
from the new signed release workflow also have a Sigstore signature for the checksum file. You can
check either one, so you know the file came from the maintainer and was not changed.

## Check a GPG signature

The signed archives are named `netcup-dns-api-<version>.tar.gz`, and the signature is the same
name with `.asc` added. For example, for v1.2.0:

```sh
gh release download v1.2.0 --repo aellwein/netcup-dns-api \
  --pattern 'netcup-dns-api-1.2.0.tar.gz*'

gpg --verify netcup-dns-api-1.2.0.tar.gz.asc netcup-dns-api-1.2.0.tar.gz
```

A good signature prints `Good signature from` with the maintainer's name. Before you trust the
result, confirm that the key that made the signature has the fingerprint of the maintainer:

```
FA1F0CE58313D2638809BD05D51650A7D1BE5944
```

Get the public key from a source you trust, and compare its fingerprint with the one above before
you import it. Do not trust a key only because it is attached to a release.

## Check a Sigstore signature

Releases made by the signed release workflow include `checksums.txt` and
`checksums.txt.sigstore.json`. The Sigstore bundle proves that the workflow of this repository
created the checksums, on the tag you downloaded.

You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/). Replace `X.Y.Z`
with the version you downloaded, for a release made by the signed release workflow:

```sh
gh release download vX.Y.Z --repo aellwein/netcup-dns-api \
  --pattern 'checksums.txt' --pattern 'checksums.txt.sigstore.json' --pattern 'netcup-dns-api-X.Y.Z.tar.gz'

cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/aellwein/netcup-dns-api/.github/workflows/release.yml@refs/tags/vX.Y.Z" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  checksums.txt

shasum -a 256 -c checksums.txt
```

| Check            | Command              | A good result                        |
| ---------------- | -------------------- | ------------------------------------ |
| GPG signature    | `gpg --verify`       | `Good signature from` the maintainer |
| Sigstore bundle  | `cosign verify-blob` | `Verified OK`                        |
| Archive checksum | `shasum -a 256 -c`   | `OK` for the archive                 |

## Check the source against the tag

You can also rebuild the archive from the tag and compare it with the signed one:

```sh
git archive --format=tar.gz --prefix=netcup-dns-api-1.2.0/ -o /tmp/check.tar.gz v1.2.0
```

The archive contents match the tag, but the bytes of a re-created archive can differ from the
published one, so compare the files inside rather than the archive checksums.

