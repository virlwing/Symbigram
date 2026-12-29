"""Local RSA signing identity for the X6 build. Never export it into the checkout."""
import os
from pathlib import Path
import stat
import subprocess

repo = Path(__file__).resolve().parents[2]
directory = Path(os.environ.get('SG_SIGNING_DIR', repo.parent / '.symbigram-signing')).resolve()
key = directory / 'voice.key'
certificate = directory / 'voice.pem'


def identity():
    if directory == repo or repo in directory.parents:
        raise ValueError('SG_SIGNING_DIR must be outside the repository')
    for path, kind in ((directory, stat.S_ISDIR), (key, stat.S_ISREG), (certificate, stat.S_ISREG)):
        attrs = path.lstat()
        if not kind(attrs.st_mode) or attrs.st_uid != os.getuid() or attrs.st_mode & 0o077:
            raise PermissionError('Require an owner-only signing directory and files')
    return key, certificate


def generate():
    if directory == repo or repo in directory.parents:
        raise ValueError('SG_SIGNING_DIR must be outside the repository')
    # Refuse to overwrite or silently replace a previously used identity.
    directory.mkdir(mode=0o700, exist_ok=False)
    old = os.umask(0o077)
    try:
        subprocess.run(['openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-x509',
                        '-sha256', '-days', '3650', '-subj', '/CN=Symbigram X6 Local Developer',
                        '-addext', 'basicConstraints=critical,CA:FALSE',
                        '-addext', 'keyUsage=critical,digitalSignature',
                        '-addext', 'extendedKeyUsage=codeSigning',
                        '-keyout', key, '-out', certificate], check=True)
        identity()
    finally:
        os.umask(old)


if __name__ == '__main__':
    generate()
