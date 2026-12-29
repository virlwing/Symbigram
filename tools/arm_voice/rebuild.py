"""Rebuild the local 1.0.162 test package in a new private directory."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

if __name__ == '__main__':
    repo = Path(__file__).resolve().parents[2]
    # This native path skips qmake, which normally regenerates the header.
    subprocess.run([sys.executable, repo / 'tools/gen-credentials.py'],
                   cwd=repo, check=True, stdout=subprocess.DEVNULL)
    dest = tempfile.mkdtemp(prefix='sg-voice-', dir='/tmp')
    print(dest, flush=True)
    for script in ('build.py', 'link.py', 'image.py', 'package.py'):
        subprocess.run([sys.executable, Path(__file__).with_name(script)],
                       env=dict(os.environ, SG_ARM_BUILD=dest), check=True)
    print(Path(dest) / 'Symbigram-voice.sis')
