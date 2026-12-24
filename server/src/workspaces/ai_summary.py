"""Optional grounded narrative summaries over deterministic workspace facts.

The deterministic summary renderer in ``audit.py`` remains the source of truth.
This module offers a provider seam for an optional local/server AI summariser:
the provider sees only bounded, normalized facts (no raw event data), returns
claims that must cite known event ids, and any unsupported or unsafe claim makes
the whole result fall back to the deterministic view. Safety lines and
guarantees are always returned from the deterministic renderer unchanged.
"""

from __future__ import annotations

import json
import re

from .audit import summarize_workspace
from .security import canonical_json, sha256_hex

PROMPT_VERSION = 'guardian-summary-ai-v1'
MAX_CLAIMS = 12
MAX_CLAIM_CHARS = 240
MAX_NARRATIVE_CHARS = 1200
FORBIDDEN_CLAIM_PATTERN = re.compile(r'\b(safe|safely|guaranteed?|proven?|proof)\b', re.IGNORECASE)
NUMBER_PATTERN = re.compile(r'(?<![\w.-])\d+(?:\.\d+)?(?![\w.-])')


class ProviderOutputError(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _provider_name(provider):
    name = getattr(provider, 'name', None)
    if isinstance(name, str) and name.strip():
        return name.strip()[:80]
    func_name = getattr(provider, '__name__', None)
    if isinstance(func_name, str) and func_name.strip():
        return func_name.strip()[:80]
    return type(provider).__name__[:80]


def _call_provider(provider, facts):
    if hasattr(provider, 'generate') and callable(provider.generate):
        return provider.generate(facts)
    if callable(provider):
        return provider(facts)
    raise ProviderOutputError('provider_not_callable')


def build_fact_bundle(workspace, *, presentation_mode=None, days=None):
    deterministic = summarize_workspace(workspace, presentation_mode=presentation_mode, days=days)
    statements = [
        {
            'kind': str(line.get('kind', '')),
            'text': str(line.get('text', '')),
            'evidence': list(line.get('evidence') or []),
        }
        for line in deterministic.get('lines', [])
        if isinstance(line, dict)
    ]
    facts = {
        'schema': PROMPT_VERSION,
        'mode': deterministic['mode'],
        'period_days': deterministic['period_days'],
        'total_events': deterministic['total_events'],
        'counts_by_outcome': deterministic['counts_by_outcome'],
        'counts_by_type': deterministic['counts_by_type'],
        'statements': statements,
    }
    return deterministic, facts


def _allowed_numbers(deterministic):
    values = {
        deterministic['period_days'], deterministic['total_events'],
        len(deterministic.get('all_evidence_ids') or []),
    }
    for mapping in (deterministic.get('counts_by_outcome') or {}, deterministic.get('counts_by_type') or {}):
        values.update(mapping.values())
    for line in deterministic.get('lines') or []:
        for match in NUMBER_PATTERN.findall(str(line.get('text', ''))):
            values.add(match)
    return {str(value) for value in values}


def validate_claims(output, deterministic):
    if not isinstance(output, dict) or set(output) != {'claims'}:
        raise ProviderOutputError('invalid_output_shape')
    claims = output.get('claims')
    if not isinstance(claims, list) or not claims:
        raise ProviderOutputError('missing_claims')
    if len(claims) > MAX_CLAIMS:
        raise ProviderOutputError('too_many_claims')
    known_ids = set(deterministic.get('all_evidence_ids') or [])
    allowed_numbers = _allowed_numbers(deterministic)
    clean_claims = []
    total_chars = 0
    for claim in claims:
        if not isinstance(claim, dict) or set(claim) != {'text', 'evidence'}:
            raise ProviderOutputError('invalid_claim_shape')
        text = claim.get('text')
        evidence = claim.get('evidence')
        if not isinstance(text, str) or not text.strip() or len(text.strip()) > MAX_CLAIM_CHARS:
            raise ProviderOutputError('invalid_claim_text')
        text = text.strip()
        total_chars += len(text)
        if total_chars > MAX_NARRATIVE_CHARS:
            raise ProviderOutputError('narrative_too_long')
        if FORBIDDEN_CLAIM_PATTERN.search(text):
            raise ProviderOutputError('unsupported_safety_claim')
        if not isinstance(evidence, list) or not evidence or len(evidence) > 20:
            raise ProviderOutputError('missing_claim_evidence')
        clean_evidence = []
        for event_id in evidence:
            if not isinstance(event_id, str) or event_id not in known_ids:
                raise ProviderOutputError('unknown_evidence')
            clean_evidence.append(event_id)
        for number in NUMBER_PATTERN.findall(text):
            if number not in allowed_numbers:
                raise ProviderOutputError('unsupported_number')
        clean_claims.append({'text': text, 'evidence': clean_evidence})
    return clean_claims


def generate_grounded_summary(workspace, *, presentation_mode=None, days=None, provider=None):
    """Return deterministic summary plus optional grounded AI narrative.

    With no provider, ``ai.used`` is false and the deterministic summary is
    unchanged. With a provider, only the bounded facts bundle is sent. Any
    malformed, ungrounded or unsafe provider output falls back to the
    deterministic summary with a machine-readable reason.
    """
    deterministic, facts = build_fact_bundle(workspace, presentation_mode=presentation_mode, days=days)
    facts_digest = sha256_hex(canonical_json(facts).encode('utf-8'))
    base = dict(deterministic)
    base['facts_digest'] = facts_digest
    base['ai'] = {
        'used': False,
        'provider': None,
        'prompt_version': PROMPT_VERSION,
        'claims': [],
        'fallback_reason': None,
        'facts': facts,
    }
    if provider is None:
        base['ai']['fallback_reason'] = 'no_provider_configured'
        return base
    provider_name = _provider_name(provider)
    base['ai']['provider'] = provider_name
    try:
        output = _call_provider(provider, facts)
        claims = validate_claims(output, deterministic)
    except ProviderOutputError as exc:
        base['ai']['fallback_reason'] = exc.reason
        return base
    except Exception:
        base['ai']['fallback_reason'] = 'provider_error'
        return base
    narrative = ' '.join(claim['text'] for claim in claims)
    result = dict(deterministic)
    result['summary'] = narrative
    result['facts_digest'] = facts_digest
    result['ai'] = {
        'used': True,
        'provider': provider_name,
        'prompt_version': PROMPT_VERSION,
        'claims': claims,
        'fallback_reason': None,
        'facts': facts,
    }
    return result
