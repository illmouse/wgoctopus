#!/usr/bin/env python3
"""Validate release inputs and assemble the immutable GitOps manifest."""
import argparse
import datetime
import json
import os
import re
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

SEMVER = re.compile(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-((?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?\Z')
COMPONENTS = ('agent', 'bot', 'orchestrator')
DIGEST = re.compile(r'sha256:[0-9a-f]{64}\Z')


def validate(tag, root):
    match = SEMVER.fullmatch(tag)
    if not match:
        raise ValueError('tag must be SemVer vX.Y.Z with optional prerelease (no build metadata)')
    version = tag[1:]
    base = '.'.join(match.group(i) for i in range(1, 4))
    for component in ('bot', 'orchestrator'):
        with (root / component / 'pyproject.toml').open('rb') as f:
            actual = tomllib.load(f)['project']['version']
        if actual != base:
            raise ValueError(f'{component} package version {actual} does not match {base}')
    text = (root / 'CHANGELOG.md').read_text()
    headings = list(re.finditer(r'^## \[([^]]+)\](?: - (\d{4}-\d{2}-\d{2}))?[ \t]*$', text, re.M))
    matches = [i for i, heading in enumerate(headings) if heading.group(1) == version]
    if len(matches) != 1:
        raise ValueError(f'expected exactly one changelog section for {version}')
    index = matches[0]
    heading = headings[index]
    if not heading.group(2):
        raise ValueError('release changelog heading must have a date')
    datetime.date.fromisoformat(heading.group(2))
    end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
    notes = text[heading.start():end].strip() + '\n'
    if not text[heading.end():end].strip():
        raise ValueError('release changelog section is empty')
    return notes, bool(match.group(4))


def check_remote(tag, api_url, repository, token):
    def request(path, allow_missing=False):
        url = f"{api_url.rstrip('/')}/repos/{repository}/{path}"
        req = urllib.request.Request(url, headers={
            'Authorization': f'Bearer {token}',
            'Accept': 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28',
        })
        try:
            with urllib.request.urlopen(req, timeout=30) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            if allow_missing and exc.code == 404:
                return None
            raise ValueError(f'GitHub API returned HTTP {exc.code}') from exc
        except urllib.error.URLError as exc:
            raise ValueError(f'GitHub API request failed: {exc.reason}') from exc

    if request('releases/tags/' + urllib.parse.quote(tag, safe=''), allow_missing=True) is not None:
        raise ValueError(f'release {tag} already exists')
    match = SEMVER.fullmatch(tag)
    if not match:
        raise ValueError('invalid SemVer tag')
    if match.group(4):
        return
    version = tuple(int(match.group(i)) for i in range(1, 4))
    page = 1
    while True:
        releases = request(f'releases?per_page=100&page={page}')
        if not isinstance(releases, list):
            raise ValueError('unexpected GitHub releases response')
        for item in releases:
            if item.get('draft') or item.get('prerelease'):
                continue
            other = SEMVER.fullmatch(item.get('tag_name', ''))
            if not other or other.group(4):
                raise ValueError('published stable release has an invalid SemVer tag')
            if tuple(int(other.group(i)) for i in range(1, 4)) >= version:
                raise ValueError(f"stable release {item['tag_name']} is not older than {tag}")
        if len(releases) < 100:
            return
        page += 1


def manifest(tag, sha, directory):
    if not re.fullmatch(r'[0-9a-f]{40}', sha):
        raise ValueError('commit must be a full lowercase SHA-1')
    images = {}
    for component in COMPONENTS:
        digest = (directory / f'{component}.txt').read_text().strip()
        if not DIGEST.fullmatch(digest):
            raise ValueError(f'invalid {component} digest')
        images[component] = f'ghcr.io/illmouse/wgoctopus-{component}@{digest}'
    return {'version': tag, 'commit': sha, 'images': images}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=('validate', 'manifest', 'check-remote'))
    parser.add_argument('tag')
    parser.add_argument('--root', type=Path, default=Path('.'))
    parser.add_argument('--sha')
    parser.add_argument('--digests', type=Path)
    args = parser.parse_args()
    try:
        notes, _ = validate(args.tag, args.root)
        if args.command == 'check-remote':
            check_remote(args.tag, os.environ['GITHUB_API_URL'], os.environ['GITHUB_REPOSITORY'], os.environ['GH_TOKEN'])
        elif args.command == 'validate':
            print(notes, end='')
        else:
            if not args.sha or not args.digests:
                raise ValueError('manifest requires --sha and --digests')
            print(json.dumps(manifest(args.tag, args.sha, args.digests), indent=2))
    except (ValueError, OSError, KeyError) as exc:
        print(f'release: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
