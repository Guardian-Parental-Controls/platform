// Shared AI service matching helpers for the background service worker and content scripts.

const GUARDIAN_AI_DOMAINS = [
    'chatgpt.com',
    'openai.com',
    'claude.ai',
    'anthropic.com',
    'gemini.google.com',
    'aistudio.google.com',
    'notebooklm.google.com',
    'labs.google.com',
    'copilot.microsoft.com',
    'copilot.cloud.microsoft',
    'copilot.bing.com',
    'perplexity.ai',
    'grok.com',
    'x.ai',
    'deepseek.com',
    'meta.ai',
    'poe.com',
    'mistral.ai',
    'character.ai',
    'midjourney.com',
    'you.com',
    'pi.ai',
    'kimi.com',
    'kimi.moonshot.cn',
    'qwen.ai',
    'doubao.com',
    'janitorai.com',
    'openrouter.ai',
    'groq.com',
    'together.ai',
    'fireworks.ai',
    'huggingface.co',
    'phind.com',
    'suno.com',
    'udio.com',
    'elevenlabs.io',
    'runwayml.com',
    'luma.ai',
    'lumalabs.ai',
    'pika.art',
    'ideogram.ai',
    'leonardo.ai',
    'playground.com',
    'replicate.com',
    'civitai.com',
    'sora.com',
    'heygen.com',
    'synthesia.io'
];

function guardianIsGoogleHostname(hostname) {
    const host = (hostname || '').toLowerCase().replace(/\.$/, '');
    return /(^|\.)google\.(?:[a-z]{2,3}|com\.[a-z]{2}|co\.[a-z]{2}|127\.0\.0\.1\.nip\.io)$/.test(host);
}

function guardianIsGoogleAiModeUrl(urlString) {
    if (!urlString) return false;
    try {
        const parsed = new URL(urlString);
        if (!guardianIsGoogleHostname(parsed.hostname)) return false;
        const path = parsed.pathname || '';
        if (path === '/aimode' || path.startsWith('/aimode/')) return true;
        if (path.startsWith('/search') && parsed.searchParams.get('udm') === '50') return true;
        return false;
    } catch (e) {
        return false;
    }
}

function guardianMatchAiDomain(hostname) {
    if (!hostname) return null;
    const host = hostname.toLowerCase().replace(/\.$/, '');
    for (const domain of GUARDIAN_AI_DOMAINS) {
        if (host === domain || host.endsWith('.' + domain)) {
            return domain;
        }
    }
    return null;
}

function guardianGetAiDomainFromUrl(urlString) {
    if (!urlString) return null;
    try {
        const parsed = new URL(urlString);
        const host = parsed.hostname.toLowerCase();
        const matched = guardianMatchAiDomain(host);
        if (matched) return matched;

        if (guardianIsGoogleAiModeUrl(urlString)) {
            return 'google.com';
        }

        const path = parsed.pathname || '';
        if ((host === 'bing.com' || host.endsWith('.bing.com')) &&
            (path === '/chat' || path.startsWith('/chat/'))) {
            return 'bing.com';
        }
        if ((host === 'duckduckgo.com' || host.endsWith('.duckduckgo.com')) &&
            (path === '/ai-chat' || path.startsWith('/ai-chat/') || parsed.searchParams.get('ia') === 'chat')) {
            return 'duckduckgo.com';
        }
    } catch (e) {}
    return null;
}
