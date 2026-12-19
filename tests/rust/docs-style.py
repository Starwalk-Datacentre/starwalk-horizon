"""Writing rules for the docs (CLAUDE.md): no dashes used as punctuation, never the word compliant."""
import glob
import re
import sys

files = sorted(glob.glob('docs/**/*.md', recursive=True) + ['README.md', 'CLAUDE.md'])
files = [f for f in files if '/archive/' not in f and '/reference/' not in f]
bad = 0
for f in files:
    text = open(f, encoding='utf-8').read()
    prose = re.sub(r'```.*?```', '', text, flags=re.S)
    prose = re.sub(r'`[^`]*`', '', prose)
    for line in prose.split('\n'):
        line = re.sub(r'^\s*(?:- |\d+\. )', '', line)
        if re.search(r'[\u2013\u2014]', line) or re.search(r' -{1,2} ', line):
            print('dash in prose: %s: %s' % (f, line[:90]))
            bad += 1
    if f != 'CLAUDE.md' and re.search(r'\bcompliant\b', prose, re.I):
        print('the word compliant: ' + f)
        bad += 1
print('docs style: %d problems in %d files' % (bad, len(files)))
sys.exit(1 if bad else 0)
