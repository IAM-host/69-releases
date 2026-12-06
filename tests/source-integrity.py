"""Offline syntax and local source-reference validation."""
from pathlib import Path
from html.parser import HTMLParser
from collections import Counter
from urllib.parse import urlsplit
import subprocess
import json
import re

ROOT = Path(__file__).resolve().parent.parent
sources = [*ROOT.glob('worker/src/*.js'), *ROOT.glob('worker/src/*.mjs'), *ROOT.glob('admin/public/*.js')]
for source in sources:
    result = subprocess.run(['node', '--check', str(source)], capture_output=True, text=True)
    assert result.returncode == 0, (source.name, result.stderr)

class Inspect(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.scripts = []

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if attrs.get('id'):
            self.ids.append(attrs['id'])
        if tag == 'script' and attrs.get('src') and not attrs['src'].startswith('http'):
            self.scripts.append(attrs['src'])

html = Inspect()
html.feed((ROOT / 'admin/public/index.html').read_text())
assert not [name for name, count in Counter(html.ids).items() if count > 1]
for script in html.scripts:
    assert (ROOT / 'admin/public' / urlsplit(script).path).is_file(), script
for source in sources:
    for target in re.findall(r'''(?:from\s*|import\s*)['"](\.[^'"]+)['"]''', source.read_text()):
        assert (source.parent / target).is_file(), (source.name, target)

result = {'passed': True, 'javascriptSyntaxFiles': len(sources), 'htmlUniqueIds': len(html.ids),
          'localScripts': len(html.scripts), 'relativeImportsResolve': True}
(ROOT / 'tests/source-integrity-results.json').write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps(result, indent=2))
