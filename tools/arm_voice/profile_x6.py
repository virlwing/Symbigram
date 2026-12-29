"""Build the offline X6 voice benchmark. The SIS uses the normal test UID."""
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def instrument(assembly):
    """Count issued ARM instruction slots, excluding the counter instructions.

    R9 is reserved throughout the measured C code. Split at every possible
    branch target and control transfer, including conditional returns.
    The added ADD does not affect the condition flags.
    """
    lines = []
    block = []
    def flush():
        if block:
            lines.append(f'\tadd\tr9, r9, #{len(block)}')
            lines.extend(block)
            block.clear()

    for line in assembly.splitlines():
        code = line.partition('@')[0].strip()
        if not code or code.startswith('.') or code.endswith(':'):
            flush()
            lines.append(line)
            continue
        if re.search(r'\br9\b', code):
            raise ValueError(f'counter register in use: {code}')
        block.append(line)
        if code.startswith('b') or re.search(r'\bpc\b', code) or len(block) == 255:
            flush()
    flush()
    return '\n'.join(lines) + '\n'


def local_literals(assembly):
    # Extra counter instructions may move ARM literal pools out of reach.
    # Place a private copy immediately after each affected load, skipping
    # the word at runtime. Neither the copy nor the skip is counted.
    values = dict(re.findall(r'^(\.LCPI\w+):\n\s*\.long\s+([^@\n]+)', assembly, re.M))
    def near(match):
        return f'{match[1]}8f\n\tb 9f\n8:\t.long {values[match[2]]}\n9:\n'
    return re.sub(r'^(\s*ldr\w*\s+\w+,\s*)(\.LCPI\w+)\b[^\n]*\n', near, assembly, flags=re.M)


def main():
    directory = tempfile.mkdtemp(prefix='sg-voice-', dir='/tmp')
    os.environ['SG_ARM_BUILD'] = directory
    import build
    print(directory, flush=True)
    build.overlay()
    build.generate()
    out = Path(directory)
    source = build.sources()
    source['main_s60'] = build.tools / 'x6_workload.cpp'

    def compile_one(f):
        obj = out / ('main_s60.o' if f == source['main_s60'] else f.stem + '.o')
        with (out / (f.stem + '.log')).open('w') as log:
            def run(args):
                return subprocess.run(args, cwd=build.app, stdout=log, stderr=log).returncode
            if f.suffix == '.cpp':
                extra = ['-ffixed-r9'] if f == source['main_s60'] else []
                return run(['clang++', '-std=gnu++98', '-DQT_NO_STL', '-fexceptions',
                            '-fcxx-exceptions', *extra, *build.flags(), '-c', f, '-o', obj])
            asm = obj.with_suffix('.s')
            if run(['clang', '-std=gnu89', *build.flags(), '-ffixed-r9', '-S', f, '-o', asm]):
                return 1
            text = instrument(asm.read_text())
            asm.write_text(text)
            assemble = ['clang', '-target', 'armv5te-none-eabi', '-c', asm, '-o', obj]
            if run(assemble):
                log.write('\nRetry with local literal pools\n')
                log.flush()
                asm.write_text(local_literals(text))
                return run(assemble)
            return 0

    with ThreadPoolExecutor(max_workers=4) as pool:
        failed = [f.name for f, rc in zip(source.values(), pool.map(compile_one, source.values())) if rc]
    if failed:
        sys.exit(f'Check logs in {out} for {failed}')
    for script in ('link.py', 'image.py', 'package.py'):
        subprocess.run([sys.executable, build.tools / script], check=True)
    print(out / 'Symbigram-voice.sis')


if __name__ == '__main__':
    main()
