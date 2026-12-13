#!/usr/bin/env python3
"""Compare genuine OWASP JSON reports; no vulnerability suppression or risk waiver."""
import json, pathlib, sys

def summarize(path):
    data = json.loads(pathlib.Path(path).read_text(encoding='utf-8'))
    dependencies = data['dependencies']
    hashes, pairs = set(), set()
    for dep in dependencies:
        key = dep.get('sha1') or dep.get('fileName')
        hashes.add(key)
        for related in dep.get('relatedDependencies', []):
            hashes.add(related.get('sha1') or related.get('fileName'))
        for v in dep.get('vulnerabilities', []):
            pairs.add((key, v.get('source', ''), v['name']))
    return hashes, pairs, len(dependencies)

before, prior, before_count = summarize(sys.argv[1])
after, current, after_count = summarize(sys.argv[2])
new = sorted(current - prior)
removed = sorted(prior - current)
added_deps = sorted(after - before)
print(json.dumps({'before_report_entries': before_count, 'after_report_entries': after_count,
    'before_unique_finding_pairs': len(prior), 'after_unique_finding_pairs': len(current),
    'added_dependency_identities': added_deps, 'removed_dependency_identities': sorted(before-after),
    'new_reported_finding_pairs': new, 'removed_reported_finding_pairs': removed,
    'note': 'Scanner grouping or database changes can affect finding pairs. Review any differences; no new findings is not proof of no vulnerabilities.'}, indent=2))
sys.exit(1 if new or added_deps else 0)
