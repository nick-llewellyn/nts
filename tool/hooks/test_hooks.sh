#!/bin/sh
# Functional tests for tool/hooks/.
#
# Sets up an isolated repo, points core.hooksPath at the in-tree hooks,
# exercises forbidden and allowed code paths, and asserts on exit codes
# and stderr content. Catches the regression shape `Hooks shell-syntax
# check` cannot: scripts that parse cleanly under `sh -n` but fail to
# enforce policy at runtime. Exercise recovery with real Git state and
# a local bare remote, never a network push or a real pull request.
#
# Run locally:  sh tool/hooks/test_hooks.sh
# Run from CI:  same; trap-based cleanup keeps the workspace pristine.
set -eu

REPO_ROOT=$(git rev-parse --show-toplevel)
HOOKS_DIR="$REPO_ROOT/tool/hooks"

WORK_DIR=$(mktemp -d 2>/dev/null || mktemp -d -t hooktest)
cleanup() { rm -rf "$WORK_DIR"; }
trap cleanup EXIT INT TERM

pass=0
fail=0

assert_eq() {
  if [ "$1" = "$2" ]; then
    pass=$((pass + 1)); echo "  PASS: $3"
  else
    fail=$((fail + 1))
    echo "  FAIL: $3" >&2
    echo "    expected: $1" >&2
    echo "    actual:   $2" >&2
  fi
}

assert_grep() {
  if grep -qF -- "$1" "$2"; then
    pass=$((pass + 1)); echo "  PASS: $3"
  else
    fail=$((fail + 1))
    echo "  FAIL: $3 (needle='$1' not in $2)" >&2
    sed 's/^/    | /' "$2" >&2
  fi
}

_assert_not_match() {
  _nm_flag="$1"; _nm_pat="$2"; _nm_file="$3"; _nm_label="$4"
  set +e
  grep "$_nm_flag" -- "$_nm_pat" "$_nm_file" >/dev/null 2>&1
  _nm_rc=$?
  set -e
  if [ "$_nm_rc" -eq 1 ]; then
    pass=$((pass + 1)); echo "  PASS: $_nm_label"
  elif [ "$_nm_rc" -eq 0 ]; then
    fail=$((fail + 1))
    echo "  FAIL: $_nm_label (unexpected match='$_nm_pat' in $_nm_file)" >&2
    sed 's/^/    | /' "$_nm_file" >&2
  else
    fail=$((fail + 1))
    echo "  FAIL: $_nm_label (grep $_nm_flag exited $_nm_rc on $_nm_file)" >&2
  fi
}

assert_not_grep() { _assert_not_match -qF "$1" "$2" "$3"; }
assert_not_egrep() { _assert_not_match -qE "$1" "$2" "$3"; }

# run_pre_push <out-file> <stdin-line> [remote-name [remote-url]]
# Sets global rc to the hook exit code.
run_pre_push() {
  out="$1"
  stdin_line="$2"
  shift 2
  set +e
  if [ "$#" -gt 0 ]; then
    printf '%s\n' "$stdin_line" | "$HOOKS_DIR/pre-push" "$@" >"$out" 2>&1
  else
    printf '%s\n' "$stdin_line" | "$HOOKS_DIR/pre-push" >"$out" 2>&1
  fi
  rc=$?
  set -e
}

# Verify a local protected branch pushed to a protected destination:
# recipe branches off $src_branch and reset cross-link targets $src_branch, never $dst_branch.
assert_protected_source_reset() {
  _out="$1"
  _label="$2"
  _src="$3"
  _dst="$4"
  assert_grep "Your work is on local '$_src'" "$_out" \
    "pre-push $_label recipe header names source '$_src'"
  assert_grep "git switch -c <type>/<short-slug> $_src" "$_out" \
    "pre-push $_label recipe branches from local '$_src' tip"
  assert_grep "resetting local '$_src'" "$_out" \
    "pre-push $_label epilogue points reset at source '$_src', not destination '$_dst'"
  assert_grep "origin/$_src" "$_out" \
    "pre-push $_label epilogue names canonical 'origin/$_src' reset target"
  assert_not_grep "resetting local '$_dst'" "$_out" \
    "pre-push $_label epilogue does not point reset at destination '$_dst'"
  assert_not_grep "origin/$_dst" "$_out" \
    "pre-push $_label epilogue does not name 'origin/$_dst' as reset target"
}

cd "$WORK_DIR"
# Pin the initial branch name so the test does not depend on the
# caller's `init.defaultBranch`. `git init -b main` lands HEAD on an
# unborn `main` ref directly; the previous shape (`git init` then
# `git checkout -b main`) would `fatal: a branch named 'main' already
# exists` on a future edit that lands a seed commit before the
# checkout when the caller's default is already `main`.
git init -q -b main .
git config user.email "test@example.invalid"
git config user.name "Hook Test"
git config commit.gpgsign false
git config core.hooksPath "$HOOKS_DIR"
echo seed > a.txt
git add a.txt
git -c core.hooksPath=/dev/null commit -q -m seed

echo "=== pre-commit ==="

# Two unrelated stash entries, plus staged and unstaged edits to the
# same file. A clean switch at HEAD must preserve all three snapshots.
for label in older newer; do
  echo "$label" >> a.txt
  git stash push -q -m "$label"
done
stashes=$(git stash list --format='%H %gs')
echo change >> a.txt
git add a.txt
echo unstaged >> a.txt
echo untracked > untracked.txt
tip=$(git rev-parse HEAD)
index=$(git write-tree)
work=$(git hash-object a.txt untracked.txt)
out="$WORK_DIR/pc_main.out"
set +e; git commit -m "should fail" >"$out" 2>&1; rc=$?; set -e
assert_eq 1 "$rc" "pre-commit refuses commit on main"
assert_grep 'direct commits' "$out" "pre-commit prints policy error"
# Substitute the contributor's branch name and run only the expected
# command, never interpreting arbitrary diagnostics as shell source.
recipe=$(awk '/^  git / {sub(/<type>\/<short-slug>/, "fix/recovered"); print}' "$out")
assert_eq '  git switch -c fix/recovered' "$recipe" "recovery needs only a switch"
if [ "$recipe" = '  git switch -c fix/recovered' ]; then
  sh -ec "$recipe"
  assert_eq fix/recovered "$(git branch --show-current)" "switched to the feature branch"
  assert_eq "$tip" "$(git rev-parse HEAD)" "recovery starts at the current commit"
  assert_eq "$index" "$(git write-tree)" "staged tree is unchanged"
  assert_eq "$work" "$(git hash-object a.txt untracked.txt)" "working files are unchanged"
  assert_eq '?? untracked.txt' "$(git status --porcelain -- untracked.txt)" "untracked file stays untracked"
  git commit -q -m recovered
  assert_eq "$index" "$(git rev-parse 'HEAD^{tree}')" "retry commits only staged work"
  assert_eq "$stashes" "$(git stash list --format='%H %gs')" "both unrelated stashes remain in order"
fi
git restore --staged --worktree a.txt
git checkout -q main

# Legacy 'master' branch name is also covered by the main|master
# guard. Without this assertion a regression that drops the legacy
# alternation arm would leave Hooks-behaviour green even though the
# hook docs and message promise both branch names are protected.
git checkout -q -b master
echo master-change >> a.txt
git add a.txt
out="$WORK_DIR/pc_master.out"
set +e; git commit -m "should fail" >"$out" 2>&1; rc=$?; set -e
assert_eq 1 "$rc" "pre-commit refuses commit on master"
assert_grep "direct commits to 'master'" "$out" "pre-commit prints policy error for master"
git restore --staged a.txt
git checkout -q -- a.txt
git checkout -q main
git branch -q -D master

git checkout -q -b feat/test
echo more >> a.txt
git add a.txt
out="$WORK_DIR/pc_feat.out"
set +e; git commit -m "feature commit" >"$out" 2>&1; rc=$?; set -e
assert_eq 0 "$rc" "pre-commit allows commit on feature branch"

echo "=== pre-merge-commit ==="

# Build divergent history so `git merge` records a real merge commit
# (fast-forward merges record nothing and don't fire pre-merge-commit).
git checkout -q main
echo main-side > main.txt
git add main.txt
git -c core.hooksPath=/dev/null commit -q -m "main side"
git checkout -q feat/test
echo feat-side > feat.txt
git add feat.txt
git -c core.hooksPath=/dev/null commit -q -m "feat side"
git checkout -q main

out="$WORK_DIR/pmc_main.out"
set +e; git merge --no-ff feat/test -m "merge attempt" >"$out" 2>&1; rc=$?; set -e
assert_eq 1 "$rc" "pre-merge-commit refuses merge on main"
assert_grep "merging into 'main'" "$out" "pre-merge-commit prints policy error"
git merge --abort 2>/dev/null || true
git reset -q --hard HEAD

# Legacy 'master' branch name is also covered by the main|master
# guard. Without this assertion a regression that drops the legacy
# alternation arm would leave Hooks-behaviour green even though the
# hook docs and message promise both branch names are protected.
git checkout -q -b master
out="$WORK_DIR/pmc_master.out"
set +e; git merge --no-ff feat/test -m "merge attempt" >"$out" 2>&1; rc=$?; set -e
assert_eq 1 "$rc" "pre-merge-commit refuses merge on master"
assert_grep "merging into 'master'" "$out" "pre-merge-commit prints policy error for master"
git merge --abort 2>/dev/null || true
git reset -q --hard HEAD
git checkout -q main
git branch -q -D master

git checkout -q feat/test
git checkout -q -b feat/merge-target
git checkout -q feat/test
echo extra > extra.txt
git add extra.txt
git -c core.hooksPath=/dev/null commit -q -m "feat extra"
git checkout -q feat/merge-target
out="$WORK_DIR/pmc_feat.out"
set +e; git merge --no-ff feat/test -m "feature merge" >"$out" 2>&1; rc=$?; set -e
assert_eq 0 "$rc" "pre-merge-commit allows merge on feature branch"

echo "=== pre-push ==="

sha=$(git rev-parse HEAD)
zero=0000000000000000000000000000000000000000

source_sha=$(git rev-parse feat/test)
assert_eq feat/merge-target "$(git branch --show-current)" "checkout differs from the push source"
run_pre_push "$WORK_DIR/pp_main.out" \
  "refs/heads/feat/test $source_sha refs/heads/main $zero" \
  origin git@example.invalid:repo.git
assert_eq 1 "$rc" "pre-push refuses push to refs/heads/main"
assert_grep "refs/heads/main" "$out" "pre-push prints destination ref"
# Execute the printed push against a local bare remote with a stubbed gh.
git init -q --bare -b main "$WORK_DIR/.git/remote.git"
git remote add origin "$WORK_DIR/.git/remote.git"
recipe=$(awk '/^  (git|gh) / {print}' "$out")
expected='  git push -u origin feat/test
  gh pr create --fill --base main --head feat/test'
assert_eq "$expected" "$recipe" "recovery targets the rejected refspec without a merge"
if [ "$recipe" = "$expected" ]; then
  sh -ec 'gh() { echo "$*" >> .git/gh-calls; }
'"$recipe"
  assert_eq "$source_sha" "$(git --git-dir=.git/remote.git rev-parse refs/heads/feat/test)" \
    "recovery pushed the source tip, not HEAD"
  assert_eq 'pr create --fill --base main --head feat/test' "$(cat .git/gh-calls)" \
    "only the intended PR is opened"
fi

# Feature branch -> master: target --base master and suppress local-reset epilogue.
run_pre_push "$WORK_DIR/pp_master.out" \
  "refs/heads/feat/test $sha refs/heads/master $zero" \
  origin git@example.invalid:repo.git
assert_eq 1 "$rc" "pre-push refuses push to refs/heads/master"
assert_grep "refs/heads/master" "$out" "pre-push prints destination ref for master"
assert_grep 'git push -u origin feat/test' "$out" \
  "pre-push recipe pushes the local_ref branch by name (master case)"
assert_grep 'gh pr create --fill --base master --head feat/test' "$out" \
  "pre-push recipe targets PR at the rejected destination (master case)"
assert_not_egrep '^  gh pr create --fill[[:space:]]+#' "$out" \
  "pre-push master recipe does not regress to bare 'gh pr create --fill'"
assert_not_grep "Recovery when the rule is broken" "$out" \
  "pre-push epilogue suppresses recovery cross-link on feat:master (NO-arm)"

# Local protected branches pushed to themselves (YES-arm epilogue).
run_pre_push "$WORK_DIR/pp_main_local.out" \
  "refs/heads/main $sha refs/heads/main $zero" \
  origin git@example.invalid:repo.git
assert_eq 1 "$rc" "pre-push refuses main:main push"
assert_grep 'git switch -c <type>/<short-slug> main' "$out" \
  "pre-push recipe branches from local_ref tip (not HEAD) for main:main"
assert_grep 'git push -u origin <type>/<short-slug>' "$out" \
  "pre-push recipe pushes the new branch by name for main:main"
assert_grep "Recovery when the rule is broken" "$out" \
  "pre-push epilogue emits recovery cross-link on main:main (YES-arm)"

run_pre_push "$WORK_DIR/pp_master_local.out" \
  "refs/heads/master $sha refs/heads/master $zero" \
  origin git@example.invalid:repo.git
assert_eq 1 "$rc" "pre-push refuses master:master push"
assert_grep 'git switch -c <type>/<short-slug> master' "$out" \
  "pre-push recipe branches from local_ref tip for master:master"
assert_grep "Your work is on local 'master'" "$out" \
  "pre-push recipe header names 'master' (not 'main') for master:master"
assert_not_grep 'git switch -c <type>/<short-slug> main' "$out" \
  "pre-push master:master recipe does not seed branch from 'main'"
assert_grep "Recovery when the rule is broken" "$out" \
  "pre-push epilogue emits recovery cross-link on master:master (YES-arm)"
assert_grep "origin/master" "$out" \
  "pre-push epilogue points 'master' YES-arm pushers at origin/master, not origin/main"

# HEAD refspec routing across feature branch, main, and detached HEAD.
git checkout -q feat/test
run_pre_push "$WORK_DIR/pp_head.out" \
  "HEAD $sha refs/heads/main $zero" \
  origin git@example.invalid:repo.git
assert_eq 1 "$rc" "pre-push refuses HEAD:main push"
assert_grep "HEAD points to 'feat/test'" "$out" \
  "pre-push routes HEAD push (attached to feature branch) to '*)' sub-arm"
assert_grep 'git push -u origin feat/test' "$out" \
  "pre-push HEAD '*)' sub-arm pushes the resolved branch by name"

git checkout -q main
run_pre_push "$WORK_DIR/pp_head_on_main.out" \
  "HEAD $sha refs/heads/main $zero" \
  origin git@example.invalid:repo.git
assert_eq 1 "$rc" "pre-push refuses HEAD:main push from local main"
assert_grep "HEAD is attached to" "$out" \
  "pre-push HEAD-on-main routes to 'main|master' sub-arm (not '*)')"
assert_grep 'git switch -c <type>/<short-slug> main' "$out" \
  "pre-push HEAD-on-main recipe branches from local 'main' tip"
assert_not_grep 'git push -u origin main' "$out" \
  "pre-push HEAD-on-main does not emit 'git push -u origin main'"

git checkout -q --detach "$sha"
run_pre_push "$WORK_DIR/pp_head_detached.out" \
  "HEAD $sha refs/heads/main $zero" \
  origin git@example.invalid:repo.git
assert_eq 1 "$rc" "pre-push refuses HEAD:main push from detached HEAD"
assert_grep 'pushed from detached HEAD' "$out" \
  "pre-push routes detached HEAD to 'DETACHED' sub-arm"
assert_grep 'git switch -c <type>/<short-slug>' "$out" \
  "pre-push DETACHED recipe attaches HEAD to a new feature branch"
assert_not_grep "HEAD points to 'DETACHED'" "$out" \
  "pre-push DETACHED arm does not fall through to '*)' fallback message"
git checkout -q feat/test

# Cross-protected pushes key the reset cross-link off the local source branch.
run_pre_push "$WORK_DIR/pp_master_to_main.out" \
  "refs/heads/master $sha refs/heads/main $zero" \
  origin git@example.invalid:repo.git
assert_eq 1 "$rc" "pre-push refuses master:main push"
assert_protected_source_reset "$out" "master:main" master main

run_pre_push "$WORK_DIR/pp_main_to_master.out" \
  "refs/heads/main $sha refs/heads/master $zero" \
  origin git@example.invalid:repo.git
assert_eq 1 "$rc" "pre-push refuses main:master push"
assert_protected_source_reset "$out" "main:master" main master

# HEAD:main while attached to local master must reset local master, not main.
git checkout -q -b master
run_pre_push "$WORK_DIR/pp_head_on_master_to_main.out" \
  "HEAD $sha refs/heads/main $zero" \
  origin git@example.invalid:repo.git
assert_eq 1 "$rc" "pre-push refuses HEAD:main push from local master"
assert_grep "HEAD is attached to" "$out" \
  "pre-push HEAD-on-master routes to 'main|master' sub-arm"
assert_grep 'git switch -c <type>/<short-slug> master' "$out" \
  "pre-push HEAD-on-master recipe branches from local 'master' tip"
assert_grep "resetting local 'master'" "$out" \
  "pre-push HEAD-on-master epilogue points reset at source 'master', not destination 'main'"
assert_grep "origin/master" "$out" \
  "pre-push HEAD-on-master epilogue names canonical 'origin/master' reset target"
assert_not_grep "resetting local 'main'" "$out" \
  "pre-push HEAD-on-master epilogue does not point reset at destination 'main'"
assert_not_grep "origin/main" "$out" \
  "pre-push HEAD-on-master epilogue does not name 'origin/main' as reset target"
git checkout -q feat/test
git branch -q -D master

# Deletion of protected branches emits a no-recovery message.
for target in main master; do
  run_pre_push "$WORK_DIR/pp_delete_${target}.out" \
    "(delete) $zero refs/heads/$target $zero" \
    origin git@example.invalid:repo.git
  assert_eq 1 "$rc" "pre-push refuses delete of refs/heads/$target"
  assert_grep "Deleting the protected branch is itself forbidden" "$out" \
    "pre-push routes ':$target' delete shape to no-recovery message"
  if [ "$target" = main ]; then
    assert_not_grep 'git push origin (delete)' "$out" \
      "pre-push does not emit invalid 'git push origin (delete)' recipe"
  fi
done

# Non-branch refs fall back to pushing the ref under its own name.
run_pre_push "$WORK_DIR/pp_tag_main.out" \
  "refs/tags/v1.0 $sha refs/heads/main $zero" \
  origin git@example.invalid:repo.git
assert_eq 1 "$rc" "pre-push refuses non-branch ref pushed to main"
assert_grep 'not a branch under refs/heads/' "$out" \
  "pre-push routes non-branch refs to the fallback recovery message"
assert_grep 'git push origin refs/tags/v1.0' "$out" \
  "pre-push fallback recipe pushes the non-branch ref under its own name"

run_pre_push "$WORK_DIR/pp_feat.out" \
  "refs/heads/feat/test $sha refs/heads/feat/test $zero" \
  origin git@example.invalid:repo.git
assert_eq 0 "$rc" "pre-push allows push to feature branch"

# Alternate remote name interpolation and canonical origin reset target.
run_pre_push "$WORK_DIR/pp_main_fork.out" \
  "refs/heads/feat/test $sha refs/heads/main $zero" \
  fork git@example.invalid:fork.git
assert_eq 1 "$rc" "pre-push refuses push to main on alternate remote"
assert_grep 'git push -u fork feat/test' "$out" \
  "pre-push interpolates alternate remote name in recipe"
assert_not_grep 'fork/main' "$out" \
  "pre-push NO-arm fork epilogue suppressed: no 'fork/main' in output"
assert_not_grep 'origin/main' "$out" \
  "pre-push NO-arm fork epilogue suppressed: no 'origin/main' in output"

run_pre_push "$WORK_DIR/pp_main_fork_local.out" \
  "refs/heads/main $sha refs/heads/main $zero" \
  fork git@example.invalid:fork.git
assert_eq 1 "$rc" "pre-push refuses main:main push to alternate remote"
assert_grep "Recovery when the rule is broken" "$out" \
  "pre-push epilogue emits recovery cross-link on main:main fork (YES-arm)"
assert_not_grep 'fork/main' "$out" \
  "pre-push YES-arm fork epilogue does not point reset at fork/main"
assert_grep 'origin/main' "$out" \
  "pre-push YES-arm fork epilogue points reset at origin/main (canonical)"

# No-args invocation falls back to 'origin'.
run_pre_push "$WORK_DIR/pp_main_noargs.out" \
  "refs/heads/feat/test $sha refs/heads/main $zero"
assert_eq 1 "$rc" "pre-push refuses push to main with no-args invocation"
assert_grep 'git push -u origin feat/test' "$out" \
  "pre-push falls back to 'origin' when invoked with no args"

echo
echo "=== summary ==="
echo "passed: $pass"
echo "failed: $fail"
[ "$fail" -eq 0 ]
