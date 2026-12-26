#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Metacraft Labs / Schelling Point Labs
# SPDX-License-Identifier: Apache-2.0
"""The `check-license` pre-commit hook runs, and refuses a missing licence.

`flake.nix` declares the hook as a whole-repository check: its entry ignores
file names (`pass_filenames = false`) and fails when the repository root has
none of LICENSE, LICENSE-APACHE and LICENSE-MIT. It also sets
`files = "^$"`, a pattern no path matches. pre-commit and prek both skip a
hook whose file filter matched nothing ("(no files to check) Skipped") unless
the hook sets `always_run`, so without it the check could never fail: a
commit that deletes LICENSE went through with the hook reported as skipped.

This test takes the hook exactly as the flake generates it and runs it on a
throwaway repository:

1. clean: LICENSE committed, an ordinary tracked file changed and staged.
   The hook must run and pass.
2. fault: the same change, with LICENSE deleted and the deletion staged.
   The hook must run and fail with its error message.
3. fault, `--all-files`: the same tree checked as a whole. Must fail too.

"Must run" means the output names the hook and does not report it skipped;
a skipped hook exits 0 and would otherwise read as a pass in case 1.

Nothing is mocked. The hook definition is the real generated configuration,
read by evaluating this checkout's flake (`nix eval` of the dev shell's
shellHook, which names the generated `pre-commit-config.json`, then
`nix derivation show` of that file for its content; nothing is built). The
hook runner is the real prek or pre-commit; the repository is a real git
repository in a temporary directory. Needs `nix` and `git` on PATH, and
prek or pre-commit (the dev shell provides one; or pass `--tool`). The flake's
inputs must already be in the local Nix store, or Nix must be able to fetch
them.
"""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
HOOK_ID = 'check-license'
FAULT_MESSAGE = 'No license file'
CONFIG_PATH = re.compile(r'/nix/store/[0-9a-z]{32}-pre-commit-config\.json')


def nix_system():
    """The Nix system double of this host, e.g. `x86_64-linux`."""
    machine = platform.machine().lower()
    arch = {'amd64': 'x86_64', 'arm64': 'aarch64'}.get(machine, machine)
    if sys.platform not in ('darwin', 'linux'):
        sys.exit(f'FAIL: the flake declares no dev shell for {sys.platform}')
    return f'{arch}-{sys.platform}'


def generated_config(flake):
    """Return the parsed pre-commit configuration the flake generates.

    git-hooks.nix writes the configuration as a derivation whose `rawJSON`
    attribute is the configuration itself, and the dev shell's shellHook names
    its output path. Reading the attribute needs evaluation only.
    """
    hook = subprocess.run(
        ['nix', 'eval', '--raw', f'{flake}#devShells.{nix_system()}.default.shellHook'],
        check=True, capture_output=True, text=True).stdout
    paths = sorted(set(CONFIG_PATH.findall(hook)))
    if len(paths) != 1:
        sys.exit(f'FAIL: expected one generated pre-commit-config.json in the shellHook, found {paths}')
    shown = json.loads(subprocess.run(['nix', 'derivation', 'show', paths[0]],
                                      check=True, capture_output=True, text=True).stdout)
    # Nix 2.32 and later nest the derivations under "derivations".
    derivations = shown.get('derivations', shown)
    if len(derivations) != 1:
        sys.exit(f'FAIL: expected one derivation for {paths[0]}, found {len(derivations)}')
    return json.loads(next(iter(derivations.values()))['env']['rawJSON'])


def only_the_hook(config):
    """The configuration with every hook but `check-license` removed.

    The other hooks name store paths that need not be built on this host;
    running one hook by id never touches them, but leaving them out makes the
    test independent of that.
    """
    hooks = [h for repo in config['repos'] for h in repo['hooks'] if h['id'] == HOOK_ID]
    if len(hooks) != 1:
        sys.exit(f'FAIL: expected one {HOOK_ID} hook in the generated configuration, found {len(hooks)}')
    trimmed = dict(config)
    trimmed['repos'] = [{'repo': 'local', 'hooks': hooks}]
    return trimmed, hooks[0]


def git_env(home):
    """An environment in which git and the hook runner read no user state."""
    return {
        'PATH': os.environ['PATH'],
        'HOME': str(home),
        'GIT_CONFIG_GLOBAL': os.devnull,
        'GIT_CONFIG_NOSYSTEM': '1',
        'GIT_TERMINAL_PROMPT': '0',
        'GIT_AUTHOR_NAME': 'io-mon test',
        'GIT_AUTHOR_EMAIL': 'test@example.invalid',
        'GIT_COMMITTER_NAME': 'io-mon test',
        'GIT_COMMITTER_EMAIL': 'test@example.invalid',
        'PRE_COMMIT_HOME': str(home / 'pre-commit'),
        'PREK_HOME': str(home / 'prek'),
    }


def make_repo(path, env):
    """A repository with LICENSE and README committed and a README change staged."""
    path.mkdir()
    git = ['git', '-C', str(path), '-c', 'core.hooksPath=' + os.devnull]
    subprocess.run(git + ['init', '-q'], check=True, env=env)
    (path / 'LICENSE').write_text('Licensed under the Apache License, Version 2.0.\n')
    (path / 'README.md').write_text('# probe\n')
    subprocess.run(git + ['add', 'LICENSE', 'README.md'], check=True, env=env)
    subprocess.run(git + ['commit', '-q', '-m', 'initial'], check=True, env=env)
    (path / 'README.md').write_text('# probe\n\nchanged\n')
    subprocess.run(git + ['add', 'README.md'], check=True, env=env)
    return git


def run_hook(tool, repo, config, env, *extra):
    result = subprocess.run([tool, 'run', '-c', str(config), HOOK_ID, *extra],
                            cwd=repo, env=env, capture_output=True, text=True)
    return result.returncode, result.stdout + result.stderr


def check(name, ok, output, failures):
    print(f"{'PASS' if ok else 'FAIL'}: {name}")
    if not ok:
        print('  ' + output.strip().replace('\n', '\n  '))
        failures.append(name)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--tool', help='prek or pre-commit executable (default: the first on PATH)')
    parser.add_argument('--flake', default=str(ROOT), help='flake to read the hook from (default: this checkout)')
    args = parser.parse_args()
    tool = args.tool or shutil.which('prek') or shutil.which('pre-commit')
    if not tool:
        sys.exit('FAIL: neither prek nor pre-commit is on PATH; run in the dev shell or pass --tool')

    config, hook = only_the_hook(generated_config(args.flake))
    print(f"hook: files={hook['files']!r} always_run={hook['always_run']} "
          f"pass_filenames={hook['pass_filenames']} stages={hook['stages']}")
    failures = []
    with tempfile.TemporaryDirectory(prefix='io-mon-check-license-') as tmp:
        tmp = Path(tmp)
        home = tmp / 'home'
        home.mkdir()
        env = git_env(home)
        config_file = tmp / 'pre-commit-config.json'
        config_file.write_text(json.dumps(config, indent=2) + '\n')

        def ran(output):
            return hook['name'] in output and 'Skipped' not in output

        clean = tmp / 'clean'
        make_repo(clean, env)
        code, out = run_hook(tool, clean, config_file, env)
        check('clean tree: the hook runs and passes', code == 0 and ran(out), out, failures)

        fault = tmp / 'fault'
        git = make_repo(fault, env)
        subprocess.run(git + ['rm', '-q', 'LICENSE'], check=True, env=env)
        code, out = run_hook(tool, fault, config_file, env)
        check('LICENSE deleted and staged: the hook runs and fails',
              code != 0 and ran(out) and FAULT_MESSAGE in out, out, failures)
        code, out = run_hook(tool, fault, config_file, env, '--all-files')
        check('LICENSE deleted, --all-files: the hook runs and fails',
              code != 0 and ran(out) and FAULT_MESSAGE in out, out, failures)

    if failures:
        print(f'{len(failures)} case(s) failed')
        return 1
    print('all cases passed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
