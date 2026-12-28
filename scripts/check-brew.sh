#!/usr/bin/env bash
set -euo pipefail

# This tap and its kegs belong to the disposable qualification runner.
test "${GITHUB_ACTIONS:-}" = true
artifacts="$(cd "$1" && pwd)"
platform="$(node -p 'process.platform + "-" + process.arch')"
case "$platform" in
  darwin-arm64|darwin-x64|linux-arm64|linux-x64) ;;
  *) echo "Unsupported Homebrew qualification platform: $platform" >&2; exit 1 ;;
esac
archives=("$artifacts"/autoreview-*-"$platform".tar.gz)
test "${#archives[@]}" -eq 1
archive="${archives[0]}"
test -f "$archive"
sum="$(shasum -a 256 "$archive" | cut -d' ' -f1)"
version="$("$artifacts/autoreview" --build-info | node -e 'process.stdout.write(JSON.parse(require("node:fs").readFileSync(0, "utf8")).version)')"
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_ANALYTICS=1
hold="$(mktemp -d)"
launcher=""
restore() {
  if [[ -n "$launcher" && -L "$hold/runner-brew" ]]; then
    if [[ -L "$launcher" && "$(readlink "$launcher")" == "$driver/bin/brew" ]]; then rm -- "$launcher"; fi
    if [[ -e "$launcher" || -L "$launcher" ]]; then
      echo "Intel qualification launcher changed unexpectedly" >&2
      return 1
    fi
    mv -- "$hold/runner-brew" "$launcher"
  fi
  rm -r -- "$hold"
}
trap restore EXIT
if [[ "$platform" == linux-* ]]; then
  # Hosted images may omit Brew or leave it outside PATH. Only bootstrap an
  # absent default prefix; never repair a partial or alternate installation.
  brew_bin=/home/linuxbrew/.linuxbrew/bin/brew
  if [[ ! -x "$brew_bin" ]]; then
    test "${RUNNER_ENVIRONMENT:-}" = github-hosted
    if command -v brew >/dev/null 2>&1 || [[ -e /home/linuxbrew/.linuxbrew || -L /home/linuxbrew/.linuxbrew ]]; then
      echo "Homebrew bootstrap requires an absent default prefix and no alternate Brew" >&2
      exit 1
    fi
    curl --fail --silent --show-error --location \
      https://raw.githubusercontent.com/Homebrew/install/1df8e3f87f3a84ebc3ec2ebde1e17fcd44909b68/install.sh \
      --output "$hold/install.sh"
    echo "1a3e980f037257256f665a6dd3a67091d6f760e62459ea73c1bbd2e454c6530b  $hold/install.sh" | shasum -a 256 --check
    NONINTERACTIVE=1 /bin/bash "$hold/install.sh"
  fi
  eval "$("$brew_bin" shellenv)"
  test "$(brew --prefix)" = /home/linuxbrew/.linuxbrew
fi
if [[ "$platform" == darwin-x64 ]]; then
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  driver="$(cd target/qualification-homebrew && pwd)"
  snapshot="$(cd target/qualification-homebrew-core && pwd)"
  test "$(git -C "$driver" rev-parse HEAD)" = 92b5c0c1991e12f761bf6d65b696b7c21ea91890
  test "$(git -C "$snapshot" rev-parse HEAD)" = 2881ed801408e20236ebd2d883ac7eaca3769485
  launcher="$(command -v brew)"
  test "$launcher" = /usr/local/bin/brew
  test -L "$launcher"
  mv -- "$launcher" "$hold/runner-brew"
  ln -s "$driver/bin/brew" "$launcher"
  test "$(brew --prefix)" = /usr/local
  test "$(cd "$(brew --repository)" && pwd -P)" = "$(cd "$driver" && pwd -P)"
  core="$driver/Library/Taps/homebrew/homebrew-core"
  mkdir -p "$(dirname "$core")"
  test ! -e "$core"
  test ! -L "$core"
  ln -s "$snapshot" "$core"
  export HOMEBREW_NO_INSTALL_FROM_API=1
fi
test ! -e "$(brew --repository openclaw/tap)"
# tap-new commits the generated tap on runners with no Git user configured.
HOMEBREW_GIT_NAME="Auto Review Fixture" HOMEBREW_GIT_EMAIL="review@example.invalid" \
  brew tap-new openclaw/tap
tap="$(brew --repository openclaw/tap)"
formula="$tap/Formula/autoreview.rb"
mkdir -p "$tap/Formula"
curl --fail --silent --show-error --location \
  https://raw.githubusercontent.com/openclaw/homebrew-tap/6ea70ae5ed3c060733fd1d1ad5cde4bb9af10548/Formula/autoreview.rb \
  --output "$hold/published.rb"
node packaging/homebrew/formula.mjs --rehearse "$version" "$archive" "$sum" "$platform" > "$hold/native.rb"
cp "$hold/native.rb" "$formula"
installed="$(brew --prefix)/bin/autoreview"
[[ ! -e "$installed" && ! -L "$installed" ]]
# A named Cellar lookup loads the formula. Let the fully qualified install be
# the first command to select it, as on a fresh operator installation.
rack="$(brew --cellar)/autoreview"
[[ ! -e "$rack" && ! -L "$rack" ]]
brew install openclaw/tap/autoreview
test "$(brew --cellar openclaw/tap/autoreview)" = "$rack"
cmp "$artifacts/autoreview" "$installed"
brew test openclaw/tap/autoreview
native_keg="$(cd "$(brew --prefix openclaw/tap/autoreview)" && pwd -P)"
copy="$hold/native copy"
link="$hold/native link"
"$installed" skill export --dir "$copy" >/dev/null
"$installed" skill export --dir "$link" --symlink >/dev/null
test ! -L "$copy"
test -L "$link"
brew uninstall openclaw/tap/autoreview
test ! -e "$native_keg"
[[ ! -e "$installed" && ! -L "$installed" ]]
# The directory link must still run its own helper once the originating keg is gone.
node scripts/check-native-review.mjs --installed-smoke "$link/scripts/autoreview" "$2" "$3"
echo "Homebrew $platform clean native install and post-uninstall review passed"

cp "$hold/published.rb" "$formula"
brew install openclaw/tap/autoreview
previous="autoreview source-sha256:d4bb9f572407ede62c0a244ca37c4f32c0be511d04741a337e06603b9f8968cb"
test "$("$installed" --version)" = "$previous"
old_skill="$(brew --prefix autoreview)/libexec/skills/autoreview"
cp -R "$old_skill" "$hold/registered-skill"
cp "$hold/native.rb" "$formula"
brew upgrade openclaw/tap/autoreview
expected="$(shasum -a 256 "$artifacts/autoreview" | cut -d' ' -f1)"
test "$("$installed" --version)" = "autoreview source-sha256:$expected"
brew test openclaw/tap/autoreview
node scripts/check-native-review.mjs --installed-smoke "$installed" "$2" "$3"
test "$(shasum -a 256 "$hold/registered-skill/scripts/autoreview" | cut -d' ' -f1)" = "${previous##*:}"
# The first uninstall covered normal dependency removal. Keep dependencies for
# the rollback, which checks the previous formula and the copies outside its keg.
HOMEBREW_NO_AUTOREMOVE=1 brew uninstall --force openclaw/tap/autoreview
cp "$hold/published.rb" "$formula"
brew install openclaw/tap/autoreview
test "$("$installed" --version)" = "$previous"
brew test openclaw/tap/autoreview
python_bin="$(brew --prefix python@3.14)/bin/python3.14"
test "$("$python_bin" "$hold/registered-skill/scripts/autoreview" --version)" = "$previous"
test "$("$python_bin" "$(brew --prefix autoreview)/libexec/skills/autoreview/scripts/autoreview" --version)" = "$previous"
for selection in "$copy" "$link"; do
  "$artifacts/autoreview" skill verify --dir "$selection" >/dev/null
done
echo "Homebrew $platform upgrade and rollback to v0.12.0 preserved both native selections"
