"""Exact masking of known secret values in diagnostic text."""


def redact(text, secrets):
    spans = []
    for secret in set(filter(None, secrets)):
        start = text.find(secret)
        while start != -1:
            spans.append((start, start + len(secret)))
            start = text.find(secret, start + 1)
    if not spans:
        return text
    spans.sort()
    merged = []
    for start, end in spans:
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    parts, pos = [], 0
    for start, end in merged:
        parts.extend((text[pos:start], '***'))
        pos = end
    return ''.join(parts) + text[pos:]
