#!/usr/bin/env bash
# Build / verify / package fallout-shelter-save-editor.
# Zero dependencies: only python3, node (optional) and zip are used.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"

CHECK_ONLY=0
[[ "${1:-}" == "--check" ]] && CHECK_ONLY=1

say() { printf '\n\033[1;33m==>\033[0m %s\n' "$*"; }

VERSION="$(tr -d '[:space:]' < VERSION)"
say "Version $VERSION"

say "1/5 Generate assets/opdata.js from assets/opdata.json"
python3 - <<'PY'
import json, os
root = os.getcwd()
data = json.load(open(os.path.join(root, 'assets', 'opdata.json'), encoding='utf-8'))
out = os.path.join(root, 'assets', 'opdata.js')
body = json.dumps(data, ensure_ascii=False, indent=2)
header = ("/* Generated from assets/opdata.json by scripts/build.sh - DO NOT EDIT BY HAND.\n"
          "   Shared op dictionary for the CLI and the web editor. */\n")
with open(out, 'w', encoding='utf-8') as f:
    f.write(header + 'window.OP_DATA = ' + body + ';\n')
print('  wrote %s (%d ops, %d presets)' % (out, len(data['ops']), len(data['presets'])))
# Keep the standalone WorkBuddy skill bundle in sync with the repo.
import shutil
shutil.copy2('scripts/shelter_cli.py', 'skill/fallout-shelter-save-editor/scripts/shelter_cli.py')
shutil.copy2('assets/opdata.json', 'skill/fallout-shelter-save-editor/assets/opdata.json')
print('  synced skill/scripts/shelter_cli.py and skill/assets/opdata.json')
PY

say "2/5 Syntax checks"
python3 -m py_compile scripts/shelter_cli.py tests/test_cli.py
if command -v node >/dev/null 2>&1; then
  for f in assets/*.js; do node --check "$f"; done
  echo "  JS syntax OK"
else
  echo "  node not found, skipping JS syntax check"
fi

say "3/5 Test suite"
python3 -m unittest discover -s tests -v

say "4/5 Asset integrity"
python3 - <<'PY'
import json, os, re, sys
root = os.getcwd()
d = json.load(open(os.path.join(root, 'assets', 'opdata.json'), encoding='utf-8'))
js = open(os.path.join(root, 'assets', 'opdata.js'), encoding='utf-8').read()
g = json.loads(js[js.index('{', js.index('window.OP_DATA')):js.rindex('}') + 1])
assert g == d, 'opdata.js is out of date (run scripts/build.sh)'
sys.path.insert(0, os.path.join(root, 'scripts'))
import shelter_cli as sc
assert set(d['ops']) == set(sc.OPS), 'op dictionary does not match CLI OPS'
app = open(os.path.join(root, 'assets', 'app.js'), encoding='utf-8').read()
block = app[app.index('const OP_IMPL = {'):app.index('function validateSpec')]
impl = set(re.findall(r'^\s{4}(\w+)\(o\)', block, re.M))
assert impl == set(d['ops']), 'op dictionary does not match web OP_IMPL: %s' % (impl ^ set(d['ops']))
print('  dictionary / CLI / web agree on %d ops' % len(d['ops']))
import filecmp
for a, b in (('scripts/shelter_cli.py', 'skill/fallout-shelter-save-editor/scripts/shelter_cli.py'),
             ('assets/opdata.json', 'skill/fallout-shelter-save-editor/assets/opdata.json')):
    assert filecmp.cmp(a, b, shallow=False), 'skill bundle out of date: ' + b
print('  standalone skill bundle is in sync')
for p in ('index.html', 'assets/app.js', 'assets/style.css', 'assets/gamedata.js',
          'assets/items.js', 'assets/i18n.js', 'assets/opdata.js'):
    assert os.path.getsize(os.path.join(root, p)) > 0, 'empty asset: ' + p
print('  all web assets non-empty')
PY

if [[ "$CHECK_ONLY" == 1 ]]; then
  say "Check complete (no package built)"
  exit 0
fi

say "5/5 Package dist/"
mkdir -p dist
OUT="dist/fallout-shelter-save-editor-v${VERSION}.zip"
rm -f "$OUT"
zip -q -r "$OUT" \
  index.html assets scripts tests examples skill README.md \
  CHANGELOG.md NOTICE VERSION LICENSE .gitignore .github \
  -x '*.pyc' -x '*__pycache__*' -x '*.sav' -x '*.bak' -x '*.DS_Store'
printf '\n\033[1;32m✓ %s (%s bytes)\033[0m\n' "$OUT" "$(wc -c < "$OUT" | tr -d ' ')"
