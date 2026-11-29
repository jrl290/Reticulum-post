#!/usr/bin/env bash
#
# deploy.sh — the only supported way to move PHP source onto a live node.
#
#   ./deploy.sh                  # deploy HEAD to both nodes
#   ./deploy.sh HEAD retichat    # ...to one node
#   ./deploy.sh 71b5229          # ...a specific ref (rollback)
#
# WHAT THIS EXISTS TO PREVENT
# ===========================
# On 2026-08-17 the working tree here held a copy of five lib files that was
# HEAD with the newest commit's fixes surgically removed — content that was in
# no commit and on no server. `scp`ing that tree would have silently reverted
# the last_seen_at staleness fix, the orphaned-local-destination cleanup and
# the path-request throttle on a live node.
#
# Three of the repo's own tests fail instantly against those files. The defence
# was already written; nothing ran it. So this script's whole job is to make the
# checks unskippable and to deploy from git rather than from the filesystem:
#
#   1. refuse a dirty working tree      — you cannot ship what isn't committed
#   2. run the test suite               — and refuse on any failure
#   3. deploy from `git archive <ref>`  — never from the working directory
#   4. lint on every node, then swap    — never a half-uploaded release live;
#      never onto a node that runs a commit the ref lacks, and with the
#      release's schema built on every node before any swap
#   5. hash-verify every node afterward — proof, not hope
#   6. only then stamp each node with the commit it runs
#
# NO NODE RUNS A MIX OF TWO RELEASES
# ==================================
# Until 2026-10-04 the code was scp'd straight into the live directory, the
# top-level files first and lib/ a few seconds later. For those seconds a node
# ran the new index.php with the old lib/ (for e3c05ea: every exchange a 500,
# every ingest "Class ReticulumPhp\WakeConfig not found"); it was linted only
# once live; and a file the ref had deleted stayed on the node for good. Now
# code reaches the nodes in two phases:
#
#   stage — every node receives the ref's *.php and lib/*.php in a fresh
#           ~/reticulum-incoming, outside the web root, and lints them with
#           its own php -l, together with every php file the node keeps in the
#           live directory that the ref does not replace or retire (config.php,
#           _test.php, a local tool): the files the live lint after the swap
#           will meet. If any file fails on any node the deploy stops there,
#           with nothing changed live on any node, stamps included.
#   swap  — then, node by node, the rollback copy is refreshed, and ONE ssh
#           command checks it, clears the stamp, mv's every incoming file over
#           its live name (lib/ first, so a request that meets a new entry
#           point meets the whole new lib/; each rename is atomic and the set
#           takes milliseconds) and removes the RETIRED files. If a rename or
#           removal fails, the same command puts back what it had changed, by
#           renames out of the rollback copy (no free space needed), stamp
#           included. It ignores a hang-up, so a dropped connection does not
#           stop it half way. The live files are then linted again.
#
# It also leaves a build stamp: build.json (write-build-stamp.sh) names the
# commit, and GET /health publishes it, so verify-live-stamp.sh can say which
# commit each node runs without credentials. /health must never name a commit
# the node was not proven to run, so before any code goes live the node's
# stamp is replaced with an unknown one ({"commit":null}), in the same command
# as the swap, and the new stamp is uploaded only after verify-deploy.sh has
# proved every node's bytes. A deploy that stops before the swap, or whose
# swap failed and was put back, leaves the node's code and stamp as they were;
# one that stops after it leaves "unknown", never the old commit's name on new
# code or the new commit's name on unverified code. The rollback copy
# (~/reticulum-rollback, outside the web root) carries the previous stamp (or
# an explicit unknown one), so restoring it does not leave the new commit's
# name on old code either.
#
# NEVER BACKWARDS BY ACCIDENT
# ===========================
# A ref that does not descend from the commit a node runs would take back what
# is live there (archive/REGISTRATION-STAGE1.md §13: a node never goes back past
# 2b2ad9c's fix). Before anything is uploaded, the deploy reads each node's
# stamp over ssh (build.json, what GET /health publishes as build.commit) and
# refuses such a ref. A stamp that names no commit (a deploy that stopped after
# its swap, or a node deployed before stamps) stops it too: what the node runs
# is then unknown, and a person decides. DEPLOY_ROLLBACK=1 deploys anyway, for
# a rollback on purpose; it prints a loud warning and is recorded in the
# deploy log.
#
# THE SCHEMA BEFORE THE SWAP
# ==========================
# Once every node has linted the ref, and before any node swaps, each node runs
# the uploaded release's migrate() against its live database (§13):
# `php ~/reticulum-incoming/index.php migrate --project-root <live directory>`,
# the node's own config read from the live directory (the upload holds none).
# It prints each object it built and how long that took, records no schema
# version (the new code's first request does, and finds everything built), and
# exits non-zero on any error or a failed probe of §12's objects; the deploy
# then stops with nothing swapped on any node. The code that is live keeps
# serving meanwhile and ignores the new objects. It ignores a hang-up and a
# closed output, like the swap, since a dropped connection would roll an index
# build back. A ref whose index.php has no migrate mode (any before Stage 1, on
# a rollback) skips the step.
#
# THE SERVER THE CONFIG NAMES
# ===========================
# A node is answered by index.php under Apache, or by the Swoole entry
# (swoole_server.php) that Passenger keeps running, as its config's
# [swoole] enable_swoole says. A running Swoole process keeps the code it
# loaded, so after each node's swap the deploy runs the new release's
# `php index.php runtime`: it routes Apache as the config says, restarts the
# Swoole app on the code now on disk (tmp/restart.txt), and checks that
# /health's runtime.server agrees; the deploy stops if it does not. A ref
# without that mode (before it, on a rollback) is refused before anything is
# uploaded to a node whose .htaccess hands requests to Swoole: set
# enable_swoole = false and run `php index.php runtime` there first.
#
# Credentials come from the environment. Keep them in a gitignored deploy.env:
#
#   export RETICHAT_SSH_PASS=...   RETICHAT_SSH_HOST=retichat@retichat.com
#   export SELECTIV_SSH_PASS=...   SELECTIV_SSH_HOST=selectiv@selectivesubconscious.com
#
# Bypass for a genuine emergency: DEPLOY_ALLOW_DIRTY=1 (tree check) and
# DEPLOY_SKIP_TESTS=1 (suite); DEPLOY_ROLLBACK=1 to deploy a ref that does not
# carry what a node runs (a rollback on purpose). Each prints a loud warning
# and is recorded in the deploy log. If you find yourself using them
# routinely, fix the cause.

set -uo pipefail

REF="${1:-HEAD}"
ONLY_NODE="${2:-}"

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_PREFIX="php/src"
REMOTE_DIR="public_html/reticulum"
# Both beside public_html, never inside it: nothing in them may be served.
# Deploys before 2026-10-04 kept the rollback copy at
# ~/public_html/reticulum-rollback, in the web root, while the rollback
# command they printed read ~/reticulum-rollback. This script never removes
# that old copy; deleting it is for a person.
INCOMING_DIR="reticulum-incoming"
ROLLBACK_DIR="reticulum-rollback"
LOG_FILE="${REPO_DIR}/.deploy.log"

RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; CYAN=$'\033[36m'; DIM=$'\033[2m'; NC=$'\033[0m'
SSH_OPTS=(-o ConnectTimeout=15 -o StrictHostKeyChecking=no -o LogLevel=ERROR)

# Files the node owns that a deploy must never overwrite: per-node secrets and
# runtime state. Deploying config.toml would push retichat's MySQL password to
# selectiv and break it.
EXCLUDE=(config.toml config.local.toml config.php _test.php)

# Files a commit deleted from php/src. Uploading only adds and replaces, so
# without this a deleted file stays on every node for good: reachable by URL,
# loadable by anything that still names it. The swap removes each one, after
# the new code is in and only once it has checked that the rollback copy holds
# it (so the rollback command restores it), unless the ref being deployed
# ships it itself: `./deploy.sh <older-ref>` keeps what that ref needs.
#
# Add a file here in the commit that deletes it. Drop an entry once every node
# has deployed past that commit; an empty list is fine. Only top-level and
# lib/ .php files, which is all the rollback copy holds, and never a file in
# EXCLUDE: deploy.sh refuses to start otherwise. Nothing that is not listed
# here is ever removed: not config, not var/, not a file the node keeps for
# itself.
RETIRED=(
  post_interface.php                     # e3c05ea
  lib/request_post_interface_trait.php   # e3c05ea
  lib/request_wake_dispatch_trait.php    # e3c05ea
  opcache_reset.php                      # after 0128a31: anyone could reset the opcache
  monitor.php                            # the admin page replaced it: it had no sign-in
)

die() { echo "${RED}✗ $*${NC}" >&2; exit 1; }
step() { echo; echo "${CYAN}▸ $*${NC}"; }

# File names that go into remote shell commands: only plain ones pass.
NAME_RE='^(lib/)?[A-Za-z0-9._-]+\.php$'

for retired in ${RETIRED[@]+"${RETIRED[@]}"}; do
  [[ "$retired" =~ $NAME_RE ]] \
    || die "RETIRED may list only top-level and lib/ .php files, all the rollback copy holds: ${retired}"
  for excluded in "${EXCLUDE[@]}"; do
    [[ "$retired" != "$excluded" ]] \
      || die "RETIRED lists ${retired}, a file the node owns (EXCLUDE); a deploy never removes it"
  done
done

trap 'echo "${RED}deploy aborted${NC}"' ERR

# ── 1. The tree must be clean ────────────────────────────────────────────
step "Checking working tree"

if ! git -C "$REPO_DIR" rev-parse --verify "$REF" >/dev/null 2>&1; then
  die "not a valid git ref: ${REF}"
fi

DIRTY="$(git -C "$REPO_DIR" status --porcelain -- "$SRC_PREFIX")"
if [[ -n "$DIRTY" ]]; then
  if [[ "${DEPLOY_ALLOW_DIRTY:-0}" == "1" ]]; then
    echo "${YELLOW}⚠ working tree is dirty and DEPLOY_ALLOW_DIRTY=1 — deploying ${REF} anyway${NC}"
    echo "${YELLOW}  (the files below are NOT what will be deployed)${NC}"
    sed 's/^/    /' <<< "$DIRTY"
  else
    echo "${RED}Uncommitted changes under ${SRC_PREFIX}:${NC}"
    sed 's/^/    /' <<< "$DIRTY"
    echo
    echo "${DIM}Deploys come from git, not from your filesystem. Commit the work"
    echo "(or stash it) so that what runs in production is a thing you can name,"
    echo "diff and roll back to.${NC}"
    die "refusing to deploy with a dirty working tree"
  fi
else
  echo "  ${GREEN}✓${NC} clean"
fi

REF_SHA="$(git -C "$REPO_DIR" rev-parse --short "$REF")"
REF_FULL="$(git -C "$REPO_DIR" rev-parse --verify "${REF}^{commit}")"
REF_SUBJECT="$(git -C "$REPO_DIR" log -1 --format=%s "$REF")"
echo "  ${GREEN}✓${NC} deploying ${REF_SHA} — ${REF_SUBJECT}"

# ── 2. The suite must be green ───────────────────────────────────────────
step "Running test suite"

if [[ "${DEPLOY_SKIP_TESTS:-0}" == "1" ]]; then
  echo "  ${YELLOW}⚠ skipped (DEPLOY_SKIP_TESTS=1)${NC}"
else
  TEST_FAIL=0
  for test_file in "$REPO_DIR/php/tests"/*.php; do
    [[ -f "$test_file" ]] || continue
    name="$(basename "$test_file")"
    # stubs/ holds fixtures, not runnable tests
    [[ "$name" == "static_check_methods.php" ]] && continue
    printf "  %-34s " "$name"
    if output="$("$(command -v php)" "$test_file" 2>&1)"; then
      echo "${GREEN}✓${NC}"
    else
      echo "${RED}✗${NC}"
      sed 's/^/      /' <<< "$output" | tail -12
      TEST_FAIL=$((TEST_FAIL + 1))
    fi
  done

  printf "  %-34s " "static_check_methods.php"
  if "$(command -v php)" "$REPO_DIR/php/tests/static_check_methods.php" 2>&1 | grep -q "Undefined: 0"; then
    echo "${GREEN}✓${NC}"
  else
    echo "${RED}✗ undefined methods${NC}"
    TEST_FAIL=$((TEST_FAIL + 1))
  fi

  if [[ $TEST_FAIL -gt 0 ]]; then
    echo
    echo "${DIM}A red suite is the reason regressions ship. Fix the failure, or if it"
    echo "is a known divergence, document it with assertKnownDivergence() so the"
    echo "next real failure is visible.${NC}"
    die "${TEST_FAIL} test file(s) failed — not deploying"
  fi
  echo "  ${GREEN}✓${NC} suite green"
fi

# ── 3. Materialise the ref (never the working directory) ─────────────────
step "Staging ${REF_SHA} from git"

STAGE="$(mktemp -d)"
cleanup() { rm -rf "$STAGE"; }
trap 'cleanup; echo "${RED}deploy aborted${NC}"' ERR
trap cleanup EXIT

git -C "$REPO_DIR" archive "$REF" "$SRC_PREFIX" | tar -x -C "$STAGE" \
  || die "git archive failed"

STAGE_SRC="$STAGE/$SRC_PREFIX"
for excluded in "${EXCLUDE[@]}"; do
  rm -f "$STAGE_SRC/$excluded"
done

FILE_COUNT="$(find "$STAGE_SRC" -name '*.php' -type f | wc -l | tr -d ' ')"
echo "  ${GREEN}✓${NC} ${FILE_COUNT} php files staged from git (working tree untouched)"

"$REPO_DIR/write-build-stamp.sh" "$REF" "$STAGE_SRC" || die "could not write the build stamp"
echo "  ${GREEN}✓${NC} build stamp: $(cat "$STAGE_SRC/build.json")"

# The ref's code as paths under php/src, lib/ first: the swap renames in this
# order. The names go into remote shell commands, so only plain ones pass.
CODE_FILES=""
for path in "$STAGE_SRC"/lib/*.php "$STAGE_SRC"/*.php; do
  [[ -f "$path" ]] || continue
  rel="${path#"$STAGE_SRC"/}"
  [[ "$rel" =~ $NAME_RE ]] || die "${REF_SHA} has a file name this script will not put in a shell command: ${rel}"
  CODE_FILES="${CODE_FILES:+${CODE_FILES} }${rel}"
done
[[ -n "$CODE_FILES" ]] || die "${REF_SHA} has no php files under ${SRC_PREFIX}"

# The RETIRED files this ref does not ship: the swap removes exactly these.
# (RETIRED's names were checked at the top.)
REMOVE_FILES=""
for retired in ${RETIRED[@]+"${RETIRED[@]}"}; do
  case " ${CODE_FILES} " in
    *" ${retired} "*) echo "  ${DIM}${retired} is RETIRED but ${REF_SHA} ships it — kept${NC}" ;;
    *) REMOVE_FILES="${REMOVE_FILES:+${REMOVE_FILES} }${retired}" ;;
  esac
done
[[ -z "$REMOVE_FILES" ]] || echo "  ${GREEN}✓${NC} retiring, where present: ${REMOVE_FILES}"

# Sentinels the remote commands print last, so a lint or swap that did not
# run to the end (a dropped connection, a missing directory) is never read as
# one that found nothing wrong. SWAP_UNDONE: the swap failed part way and put
# back everything it had changed.
LINT_OK="lint-ok"
SWAP_OK="swap-ok"
SWAP_UNDONE="swap-undone"

# A remote shell function: php -l "$1", printing nothing when it passes and
# otherwise "$2$1: php -l exited N" with php's own messages. Quoted, so a file
# the node keeps may have any name.
REMOTE_LINT_FN="lint() { out=\$(php -l \"\$1\" 2>&1) || echo \"\$2\$1: php -l exited \$?\"; printf '%s\n' \"\$out\" | grep -v '^No syntax errors'; }"

# ── 4. Upload to every node, outside its web root, and lint there ────────
# Sets host, scp_cmd and ssh_cmd for one node; returns 1 when its host is not
# configured. stage_node, swap_node and stamp_node declare them local before
# calling.
node_commands() {
  local host_var="$1" pass_var="$2"
  local pass="${!pass_var:-}"
  host="${!host_var:-}"
  [[ -n "$host" ]] || return 1

  if [[ -n "$pass" ]]; then
    command -v sshpass >/dev/null 2>&1 || die "sshpass required when ${pass_var} is set"
    scp_cmd=(env "SSHPASS=$pass" sshpass -e scp "${SSH_OPTS[@]}")
    ssh_cmd=(env "SSHPASS=$pass" sshpass -e ssh "${SSH_OPTS[@]}")
  else
    scp_cmd=(scp "${SSH_OPTS[@]}" -o BatchMode=yes)
    ssh_cmd=(ssh "${SSH_OPTS[@]}" -o BatchMode=yes)
  fi
}

# The command that puts a node's rollback copy back. It names the password
# variable, never its value, so a deploy's output carries no secret.
rollback_hint() {
  local host="$1" pass_var="$2" via
  if [[ -n "${!pass_var:-}" ]]; then
    via="SSHPASS=\"\$${pass_var}\" sshpass -e ssh ${SSH_OPTS[*]}"
  else
    via="ssh ${SSH_OPTS[*]} -o BatchMode=yes"
  fi
  echo "${YELLOW}  roll back with: ${via} ${host} 'cp -r ~/${ROLLBACK_DIR}/* ~/${REMOTE_DIR}/'${NC}"
}

# Step 4a, NEVER BACKWARDS BY ACCIDENT (above): the commit a node runs, read
# from its stamp as GET /health reads it (BuildStamp::read: a 40-hex commit or
# nothing), must be an ancestor of the ref. Nothing is uploaded before every
# node has passed. The sentinel tells a stamp that names no commit from a
# node that did not answer.
STAMP_READ="stamp-read"

check_node_ancestry() {
  local label="$1" host_var="$2" pass_var="$3"
  local host answer live
  local -a scp_cmd ssh_cmd

  if ! node_commands "$host_var" "$pass_var"; then
    echo "  ${DIM}skipped — ${host_var} not set${NC}"
    return 0
  fi
  answer="$("${ssh_cmd[@]}" "$host" "cat ~/${REMOTE_DIR}/build.json 2>/dev/null; echo; echo ${STAMP_READ}")"
  [[ "${answer##*$'\n'}" == "$STAMP_READ" ]] \
    || die "${label}: could not read the commit it runs (no answer from the node; nothing changed on any node)"
  live="$(php -r '
    $d = json_decode(stream_get_contents(STDIN), true);
    $c = is_array($d) && is_string($d["commit"] ?? null) ? $d["commit"] : "";
    echo preg_match("/^[0-9a-f]{40}$/", $c) === 1 ? $c : "";
  ' <<< "${answer%$'\n'*}")"

  if [[ -z "$live" ]]; then
    if [[ "${DEPLOY_ROLLBACK:-0}" == "1" ]]; then
      echo "  ${YELLOW}⚠ ${label} names no commit and DEPLOY_ROLLBACK=1 — deploying ${REF_SHA} anyway${NC}"
      return 0
    fi
    echo "${RED}  ${label}'s stamp names no commit: a deploy stopped after its swap, or the node predates stamps.${NC}"
    echo "${DIM}  Find out what it runs (./verify-deploy.sh <ref> <node> compares its bytes), then deploy"
    echo "  with DEPLOY_ROLLBACK=1 if ${REF_SHA} is what it should run.${NC}"
    die "${label}: the commit it runs is unknown — nothing changed on any node"
  fi
  if git -C "$REPO_DIR" merge-base --is-ancestor "$live" "$REF_FULL" 2>/dev/null; then
    echo "  ${GREEN}✓${NC} ${label} runs ${live:0:7}, which ${REF_SHA} carries"
    return 0
  fi
  local why="${REF_SHA} does not descend from it"
  git -C "$REPO_DIR" cat-file -e "${live}^{commit}" 2>/dev/null \
    || why="it is not in this repository (fetch, or it was deployed from elsewhere)"
  if [[ "${DEPLOY_ROLLBACK:-0}" == "1" ]]; then
    echo "  ${YELLOW}⚠ ${label} runs ${live:0:7} and ${why} — DEPLOY_ROLLBACK=1, deploying ${REF_SHA} anyway${NC}"
    return 0
  fi
  echo "${RED}  ${label} runs ${live:0:7}, and ${why}: this deploy would take back what is live there.${NC}"
  echo "${DIM}  For a rollback on purpose, run it again with DEPLOY_ROLLBACK=1.${NC}"
  die "${label}: ${REF_SHA} does not carry the commit it runs — nothing changed on any node"
}

# Step 4b, THE SCHEMA BEFORE THE SWAP (above), on one staged node. The live
# directory's real path is the project root, so the node's own config is read.
MIGRATE_OK="migrate-ok"
# index.php's migrate mode; a ref without it (before Stage 1) skips step 4b.
MIGRATE_MARKER='function runIndexMigrate('

migrate_node() {
  local label="$1" host_var="$2" pass_var="$3"
  local host migrated
  local -a scp_cmd ssh_cmd
  node_commands "$host_var" "$pass_var" || die "${label}: ${host_var} vanished between upload and schema"

  local migrate="cd ~/${REMOTE_DIR} || exit 1; root=\$(pwd -P) || exit 1; trap '' HUP PIPE"
  migrate+="; php ~/${INCOMING_DIR}/index.php migrate --project-root \"\$root\" 2>&1 && echo ${MIGRATE_OK}"
  migrated="$("${ssh_cmd[@]}" "$host" "$migrate")"
  sed -e "/^${MIGRATE_OK}\$/d" -e 's/^/    /' <<< "${migrated:-(no answer from the node)}"
  if [[ "${migrated##*$'\n'}" != "$MIGRATE_OK" ]]; then
    die "${label}: the schema step failed — nothing went live on any node (what it built stays; the live code ignores it)"
  fi
  echo "  ${GREEN}✓${NC} ${label} — schema ready for ${REF_SHA} (no version recorded; its first request records it)"
}

# index.php's runtime mode (THE SERVER THE CONFIG NAMES); a ref without it
# skips the step, and is refused where the node is routed to Swoole.
RUNTIME_MARKER='SwooleSetup::apply('
SWOOLE_BLOCK_MARKER='# BEGIN Reticulum Swoole'
RUNTIME_OK="runtime-ok"

runtime_node() {
  local label="$1" host="$2"
  local applied
  applied="$("${ssh_cmd[@]}" "$host" "cd ~/${REMOTE_DIR} || exit 1; trap '' HUP PIPE; php index.php runtime 2>&1 && echo ${RUNTIME_OK}")"
  sed -e "/^${RUNTIME_OK}\$/d" -e 's/^/    /' <<< "${applied:-(no answer from the node)}"
  if [[ "${applied##*$'\n'}" != "$RUNTIME_OK" ]]; then
    rollback_hint "$host" "$pass_var"
    die "${label}: the code is live, but the server its config names does not answer (php index.php runtime failed)"
  fi
}

# Nodes holding this ref, linted, in ~/reticulum-incoming, one
# "label|host_var|pass_var" per line; step 5 swaps exactly these.
STAGED=""

stage_node() {
  local label="$1" host_var="$2" pass_var="$3"
  local host
  local -a scp_cmd ssh_cmd

  if ! node_commands "$host_var" "$pass_var"; then
    echo "  ${DIM}skipped — ${host_var} not set${NC}"
    return 0
  fi

  if ! grep -qF "$RUNTIME_MARKER" "$STAGE_SRC/index.php" \
    && "${ssh_cmd[@]}" "$host" "grep -qF '${SWOOLE_BLOCK_MARKER}' ~/${REMOTE_DIR}/.htaccess 2>/dev/null"; then
    die "${label} is routed to Swoole, and ${REF_SHA} has no runtime mode to restart or remove it: set enable_swoole = false there and run php index.php runtime first (nothing changed)"
  fi

  # A fresh incoming directory every deploy, so nothing a previous one left
  # there can be linted or swapped in. The live directory is only created,
  # on a node never deployed to; on any other it is not touched.
  "${ssh_cmd[@]}" "$host" "rm -rf ~/${INCOMING_DIR} && mkdir -p ~/${INCOMING_DIR}/lib ~/${REMOTE_DIR}/lib" \
    || die "${label}: could not create ~/${INCOMING_DIR} (nothing live changed)"

  "${scp_cmd[@]}" "$STAGE_SRC"/*.php "$host:~/${INCOMING_DIR}/" >/dev/null \
    || die "${label}: upload of top-level files to ~/${INCOMING_DIR} failed (nothing live changed)"
  if compgen -G "$STAGE_SRC/lib/*.php" >/dev/null; then
    "${scp_cmd[@]}" "$STAGE_SRC"/lib/*.php "$host:~/${INCOMING_DIR}/lib/" >/dev/null \
      || die "${label}: upload of lib to ~/${INCOMING_DIR} failed (nothing live changed)"
  fi

  # The node's own php -l on every file of the ref, by name, so one that did
  # not arrive fails as well; then on every php file in the live directory
  # that the swap leaves in place (the node's config.php, _test.php, a local
  # tool), because the live lint after the swap meets those too, and a
  # failure there would come only after this node had gone live. The swap
  # renames, so incoming and live must be on one filesystem: across two, mv
  # copies and is not atomic.
  local lint stage_lint="cd ~/${INCOMING_DIR} || exit 1"
  stage_lint+="; dev() { stat -c %d \"\$1\" 2>/dev/null || stat -f %d \"\$1\"; }"
  stage_lint+="; [ \"\$(dev .)\" = \"\$(dev ~/${REMOTE_DIR})\" ] || echo '~/${INCOMING_DIR} and ~/${REMOTE_DIR} are on different filesystems'"
  stage_lint+="; ${REMOTE_LINT_FN}"
  stage_lint+="; for f in ${CODE_FILES}; do lint \"\$f\" ''; done"
  stage_lint+="; cd ~/${REMOTE_DIR} || exit 1"
  # A name with anything but the plain characters is never one of the ref's.
  stage_lint+="; for f in *.php lib/*.php; do [ -f \"\$f\" ] || continue; case \"\$f\" in *[!A-Za-z0-9._/-]*) ;; *) case ' ${CODE_FILES} ${REMOVE_FILES} ' in *\" \$f \"*) continue ;; esac ;; esac; lint \"\$f\" 'on the node, not in ${REF_SHA}: ~/${REMOTE_DIR}/'; done"
  stage_lint+="; echo ${LINT_OK}"
  lint="$("${ssh_cmd[@]}" "$host" "$stage_lint")"
  if [[ "$lint" != "$LINT_OK" ]]; then
    echo "${RED}  the lint on ${label} failed:${NC}"
    sed -e "/^${LINT_OK}\$/d" -e 's/^/    /' <<< "${lint:-(no answer from the node)}"
    die "${label}: a file does not parse there (${REF_SHA}'s, or one the node keeps) — nothing went live on any node"
  fi

  STAGED="${STAGED}${label}|${host_var}|${pass_var}"$'\n'
  echo "  ${GREEN}✓${NC} ${label} — in ~/${INCOMING_DIR} and parsing (not live yet)"
}

swap_node() {
  local label="$1" host_var="$2" pass_var="$3"
  local host
  local -a scp_cmd ssh_cmd
  node_commands "$host_var" "$pass_var" || die "${label}: ${host_var} vanished between upload and swap"

  echo "  ${DIM}backing up current state${NC}"
  # The rollback copy keeps the node's current stamp; a node deployed before
  # stamps gets an explicit unknown one, so restoring the copy never leaves
  # this deploy's commit named on the old code.
  "${ssh_cmd[@]}" "$host" \
    "cd ~/${REMOTE_DIR} && rm -rf ~/${ROLLBACK_DIR} && mkdir -p ~/${ROLLBACK_DIR}/lib && cp *.php ~/${ROLLBACK_DIR}/ 2>/dev/null; cp lib/*.php ~/${ROLLBACK_DIR}/lib/ 2>/dev/null; if [ -f build.json ]; then cp build.json ~/${ROLLBACK_DIR}/; else echo '{\"commit\":null}' > ~/${ROLLBACK_DIR}/build.json; fi; true" \
    || die "${label}: backup failed"

  # The swap, in ONE command. It ignores a hang-up and a closed output, so a
  # connection that drops part way does not leave half a release live: the
  # node finishes (or undoes) the swap on its own. It refuses, with nothing
  # changed, unless every incoming file is there and the rollback copy holds
  # every live file it replaces or removes, and the stamp. Then the stamp says
  # "unknown" (from here until the stamp step the node's code is unproven),
  # every file is renamed over its live name, and the RETIRED files the ref
  # does not ship are removed. If any of that fails, it puts back what it had
  # changed, each file by a rename again: out of the rollback copy what was
  # there before, and back into ~/reticulum-incoming what was not (it never
  # deletes a file to undo), then the old stamp. Renames need no free space,
  # so the undo still works on the full disk that may have stopped the swap;
  # the copy is spent by it, and the next deploy makes a new one.
  local inc="~/${INCOMING_DIR}" rb="~/${ROLLBACK_DIR}"
  local swap="cd ~/${REMOTE_DIR} || exit 1"
  swap+="; trap '' HUP PIPE"
  swap+="; for f in ${CODE_FILES}; do [ -f ${inc}/\$f ] || { echo \"${inc}/\$f is missing; nothing changed\"; exit 1; }; done"
  swap+="; for f in *.php lib/*.php; do [ -f \"\$f\" ] || continue; sum=\$(cksum < \"\$f\") && [ \"\$sum\" = \"\$(cksum 2>/dev/null < ${rb}/\"\$f\")\" ] || { echo \"${rb} does not hold \$f; nothing changed\"; exit 1; }; done"
  swap+="; [ -f ${rb}/build.json ] || { echo '${rb} does not hold build.json; nothing changed'; exit 1; }"
  swap+="; failed= moved="
  swap+="; echo '{\"commit\":null}' > build.json || failed=build.json"
  swap+="; if [ -z \"\$failed\" ]; then for f in ${CODE_FILES}; do mv -f ${inc}/\$f \$f || { failed=\$f; break; }; moved=\"\$moved \$f\"; done; fi"
  if [[ -n "$REMOVE_FILES" ]]; then
    swap+="; if [ -z \"\$failed\" ]; then for f in ${REMOVE_FILES}; do rm -f \$f || { failed=\$f; break; }; done; fi"
  fi
  swap+="; if [ -n \"\$failed\" ]; then bad="
  swap+="; put_back() { mv -f ${rb}/\$1 \$1; }"
  swap+="; for f in \$moved; do if [ -f ${rb}/\$f ]; then put_back \$f || bad=\"\$bad \$f\"; else mv -f \$f ${inc}/\$f || bad=\"\$bad \$f\"; fi; done"
  if [[ -n "$REMOVE_FILES" ]]; then
    swap+="; for f in ${REMOVE_FILES}; do [ -f \$f ] || [ ! -f ${rb}/\$f ] || put_back \$f || bad=\"\$bad \$f\"; done"
  fi
  swap+="; put_back build.json || bad=\"\$bad build.json\""
  swap+="; if [ -z \"\$bad\" ]; then echo \"could not put \$failed in place; put back the release the node ran, stamp included, from ${rb}\"; echo ${SWAP_UNDONE}"
  swap+="; else echo \"could not put \$failed in place, and could not put back:\$bad\"; fi"
  swap+="; exit 1; fi"
  swap+="; echo ${SWAP_OK}"

  local swapped
  swapped="$("${ssh_cmd[@]}" "$host" "$swap")"
  if [[ "$swapped" != "$SWAP_OK" ]]; then
    echo "${RED}  the swap on ${label} did not report success:${NC}"
    sed -e "/^${SWAP_OK}\$/d" -e "/^${SWAP_UNDONE}\$/d" -e 's/^/    /' <<< "${swapped:-(no answer from the node)}"
    if [[ "${swapped##*$'\n'}" == "$SWAP_UNDONE" ]]; then
      die "${label}: swap failed and was undone — the node runs the release it ran before, stamp included"
    fi
    rollback_hint "$host" "$pass_var"
    die "${label}: swap failed — unless it says nothing changed, roll back"
  fi

  # Syntax-check what is now live, in place, as it serves requests.
  local lint
  lint="$("${ssh_cmd[@]}" "$host" "cd ~/${REMOTE_DIR} || exit 1; ${REMOTE_LINT_FN}; for f in *.php lib/*.php; do [ -f \"\$f\" ] || continue; lint \"\$f\" ''; done; echo ${LINT_OK}" 2>/dev/null)"
  if [[ "$lint" != "$LINT_OK" ]]; then
    echo "${RED}  syntax errors on ${label}:${NC}"
    sed -e "/^${LINT_OK}\$/d" -e 's/^/    /' <<< "${lint:-(no answer from the node)}"
    rollback_hint "$host" "$pass_var"
    die "${label}: deployed code does not parse (or could not be linted)"
  fi

  if grep -qF "$RUNTIME_MARKER" "$STAGE_SRC/index.php"; then
    runtime_node "$label" "$host"
  fi

  DEPLOYED="${DEPLOYED}${label}|${host_var}|${pass_var}"$'\n'
  echo "  ${GREEN}✓${NC} ${label} — swapped in and parsing (rollback in ~/${ROLLBACK_DIR})"
}

# Nodes whose code went live in this run, one "label|host_var|pass_var" per
# line; step 7 stamps exactly these.
DEPLOYED=""

# Step 7: the node's bytes are proven, so it may now say which commit it runs.
stamp_node() {
  local label="$1" host_var="$2" pass_var="$3"
  local host
  local -a scp_cmd ssh_cmd
  node_commands "$host_var" "$pass_var" || die "${label}: ${host_var} vanished between deploy and stamp"
  "${scp_cmd[@]}" "$STAGE_SRC/build.json" "$host:~/${REMOTE_DIR}/build.json" >/dev/null \
    || die "${label}: upload of the build stamp failed (code is deployed and verified; /health reports no commit until a deploy completes)"
  echo "  ${GREEN}✓${NC} ${label} — /health now names ${REF_SHA}"
}

step "Checking that ${REF_SHA} carries what each node runs"
if [[ -z "$ONLY_NODE" || "$ONLY_NODE" == "retichat" ]]; then
  check_node_ancestry "retichat.com" RETICHAT_SSH_HOST RETICHAT_SSH_PASS </dev/null
fi
if [[ -z "$ONLY_NODE" || "$ONLY_NODE" == "selectiv" ]]; then
  check_node_ancestry "selectivesubconscious.com" SELECTIV_SSH_HOST SELECTIV_SSH_PASS </dev/null
fi

if [[ -z "$ONLY_NODE" || "$ONLY_NODE" == "retichat" ]]; then
  step "Uploading to retichat.com (not live yet)"
  stage_node "retichat.com" RETICHAT_SSH_HOST RETICHAT_SSH_PASS
fi
if [[ -z "$ONLY_NODE" || "$ONLY_NODE" == "selectiv" ]]; then
  step "Uploading to selectivesubconscious.com (not live yet)"
  stage_node "selectivesubconscious.com" SELECTIV_SSH_HOST SELECTIV_SSH_PASS
fi

# ── 4b. The schema, before any swap ──────────────────────────────────────
if grep -qF "$MIGRATE_MARKER" "$STAGE_SRC/index.php"; then
  while IFS='|' read -r label host_var pass_var; do
    [[ -n "$label" ]] || continue
    step "Building ${REF_SHA}'s schema on ${label} (not live yet)"
    migrate_node "$label" "$host_var" "$pass_var" </dev/null
  done <<< "$STAGED"
else
  step "Schema"
  echo "  ${DIM}${REF_SHA}'s index.php has no migrate mode (a ref before Stage 1) — skipped${NC}"
fi

# ── 5. Swap ──────────────────────────────────────────────────────────────
# Only now, with the ref parsing on every node, does anything go live. ssh
# reads stdin, so it gets /dev/null here, not the rest of the node list.
while IFS='|' read -r label host_var pass_var; do
  [[ -n "$label" ]] || continue
  step "Going live on ${label}"
  swap_node "$label" "$host_var" "$pass_var" </dev/null
done <<< "$STAGED"

# ── 6. Prove it ──────────────────────────────────────────────────────────
step "Verifying deployed bytes against ${REF_SHA}"
if "$REPO_DIR/verify-deploy.sh" "$REF" "$ONLY_NODE"; then
  VERIFY_OK=1
else
  VERIFY_OK=0
fi

printf '%s  ref=%s  nodes=%s  dirty_override=%s  tests_skipped=%s  rollback_override=%s  verified=%s\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$REF_SHA" "${ONLY_NODE:-all}" \
  "${DEPLOY_ALLOW_DIRTY:-0}" "${DEPLOY_SKIP_TESTS:-0}" "${DEPLOY_ROLLBACK:-0}" "$VERIFY_OK" >> "$LOG_FILE"

[[ $VERIFY_OK -eq 1 ]] || die "post-deploy verification failed — nodes do not match ${REF_SHA}; their /health reports no commit"

# ── 7. Stamp ─────────────────────────────────────────────────────────────
step "Stamping verified nodes"
while IFS='|' read -r label host_var pass_var; do
  [[ -n "$label" ]] || continue
  stamp_node "$label" "$host_var" "$pass_var"
done <<< "$DEPLOYED"

echo
echo "${GREEN}✓ ${REF_SHA} deployed and verified${NC}"
