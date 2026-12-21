# `agentdog git enroll --pilot` and `agentdog git undo --pilot`

Pilot only. These two commands enroll one Git repository for the Git secret-check pilot of issue #9, and undo it. Enrolling outside the pilot (more than one repository, or without `--pilot`) is the general feature. It needs the settings unlock, which this build does not have, so it is refused.

## Usage

```sh
agentdog git enroll --pilot --repo DIR [--state-dir DIR]
agentdog git undo --pilot [--state-dir DIR]
```

- `--repo`: the repository's top directory. Exactly one is required; there is no default.
- `--state-dir`: agentdog's state directory, as for `agentdog run`.

Exit codes: 0 when enrolled, or when undo left nothing to undo; 1 for a refusal, or when undo left a gap; 2 for a usage error. Both commands print one JSON object with `"pilot_only": true`. A refusal prints `pilot only: refused (<reason>): ...` on stderr.

## What enroll does

1. Without `--pilot` it stops (`unlock_required`) before it reads anything.
2. It checks the repository with agentdog's fixed-path Git call (`git rev-parse HEAD` with the guards described in the changelog for issue #9). A gap there (for example a link anywhere in `.git`, an include in the config, or no commit yet) is a refusal with that gap's reason.
3. It refuses when `.git/config` or `.git/config.worktree` mentions `hooksPath` (`hooks_path_set`), because Git would then never run the hook. It refuses when `.git/hooks` is missing (`hooks_dir_missing`) or is a link (`hooks_dir_not_a_directory`), when `pre-commit` is a link or not a regular file (`hook_not_regular`), when `pre-commit` is already the pilot hook (`hook_already_installed`), and when `pre-commit.agentdog-prior` or `pre-commit.agentdog-new` exists (`hook_name_taken`).
4. It creates the record `git-pilot.json` (mode 0600) in the state directory. The file is created only when it does not exist, so a second repository is refused (`pilot_already_enrolled`).
5. It writes the pilot hook to `pre-commit.agentdog-new` (mode 0755). If a `pre-commit` hook exists, it renames it to `pre-commit.agentdog-prior`; its bytes are not changed. It then renames the new hook to `pre-commit`. No rename replaces an existing name, and no step follows a link.
6. It marks the record `enrolled`. If a step in 5 or 6 fails, it rolls back as undo does and reports `install_failed` with the step and any gap the rollback left.

The record holds `pilot_only`, the repository path and alias (its directory name), the commit HEAD named at enroll, the time, the hook's SHA-256, whether a prior hook was chained, and `"scan": "not_built"`.

The hook never rejects a commit itself. It runs `pre-commit.agentdog-prior` with the same arguments and input when that file is executable (as Git would), so the earlier hook's decision stands. The scan is not built yet, so the hook does nothing else; the report names this as the gap `scan_not_built`.

## What undo does

With no record, undo prints `not_enrolled` and exits 0. Otherwise, in the recorded repository's `.git/hooks`:

1. A leftover `pre-commit.agentdog-new` is removed when its bytes are the start of the pilot hook (an enroll that stopped mid-write).
2. `pre-commit` is removed only when it is a regular file whose bytes are exactly the pilot hook.
3. `pre-commit.agentdog-prior` is renamed back to `pre-commit`, never over an existing file.
4. The record is removed last, and only when no step left a gap.

Anything else is left in place and named: `hook_changed` (the hook was edited or replaced), `hook_not_regular`, `new_hook_changed`, `prior_hook_blocked` (a new `pre-commit` exists while the prior hook waits), `prior_hook_missing`, `repo_unavailable`, `hooks_dir_changed`, `hook_version_differs` (the record is from a build with another hook). Run undo again after fixing the named file by hand; it finishes an undo that stopped part way. To give up on a repository that is gone, delete `git-pilot.json` from the state directory.

After enroll and undo, every file in the repository and in the state directory has the bytes and mode it had before.

## Limits

- A `core.hooksPath` in the user's global Git config is not read; it also makes Git skip the hook.
- Between renaming the prior hook away and renaming the pilot hook in, a commit in another process runs no `pre-commit` hook.
- The prior hook runs under its new name. A hook that dispatches on its own file name (`basename "$0"`) sees `pre-commit.agentdog-prior`.
- agentdog runs no program for these commands other than the fixed-path Git call. Git runs the hook on a commit.
